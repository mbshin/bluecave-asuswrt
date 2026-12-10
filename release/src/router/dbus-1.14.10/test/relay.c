/* Regression test for passing unmodified messages between connections
 *
 * Author: Simon McVittie <simon.mcvittie@collabora.co.uk>
 * Copyright © 2010-2011 Nokia Corporation
 *
 * Permission is hereby granted, free of charge, to any person
 * obtaining a copy of this software and associated documentation files
 * (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge,
 * publish, distribute, sublicense, and/or sell copies of the Software,
 * and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <config.h>

#include <glib.h>

#include <dbus/dbus.h>

#include "test-utils-glib.h"

/* This is basically a miniature dbus-daemon. We relay messages from the client
 * on the left to the client on the right.
 *
 * left      socket     left      dispatch     right    socket     right
 * client ===========>  server --------------> server ===========> client
 * conn                 conn                   conn                conn
 *
 * In the real dbus-daemon, the client connections would be out-of-process,
 * but here we're cheating and doing everything in-process.
 */

typedef struct {
    TestMainContext *ctx;
    DBusError e;
    gboolean skip;

    DBusServer *server;

    DBusConnection *left_client_conn;
    DBusConnection *left_server_conn;

    DBusConnection *right_server_conn;
    DBusConnection *right_client_conn;
    /* queue of DBusMessage received by right_client_conn */
    GQueue messages;
} Fixture;

static void
assert_no_error (const DBusError *e)
{
  if (G_UNLIKELY (dbus_error_is_set (e)))
    g_error ("expected success but got error: %s: %s", e->name, e->message);
}

static void
pc_enqueue (DBusPendingCall *pc,
            void *data)
{
  GQueue *q = data;
  DBusMessage *m = dbus_pending_call_steal_reply (pc);

  g_test_message ("reply to pending call %p is of type %d",
                  pc, dbus_message_get_type (m));
  g_queue_push_tail (q, m);
}

static DBusHandlerResult
server_message_cb (DBusConnection *server_conn,
    DBusMessage *message,
    void *data)
{
  Fixture *f = data;

  if (server_conn == f->left_server_conn)
    {
      g_assert_nonnull (f->right_server_conn);
      dbus_connection_send (f->right_server_conn, message, NULL);
    }
  else
    {
      g_assert_nonnull (f->left_server_conn);
      g_assert_nonnull (f->right_server_conn);
      g_assert_true (server_conn == f->right_server_conn);
      dbus_connection_send (f->left_server_conn, message, NULL);
    }

  return DBUS_HANDLER_RESULT_HANDLED;
}

static DBusHandlerResult
right_client_message_cb (DBusConnection *client_conn,
    DBusMessage *message,
    void *data)
{
  Fixture *f = data;

  g_assert (client_conn == f->right_client_conn);
  g_queue_push_tail (&f->messages, dbus_message_ref (message));

  return DBUS_HANDLER_RESULT_HANDLED;
}

static void
new_conn_cb (DBusServer *server,
    DBusConnection *server_conn,
    void *data)
{
  Fixture *f = data;
  dbus_bool_t have_mem;

  if (f->left_server_conn == NULL)
    {
      f->left_server_conn = dbus_connection_ref (server_conn);

      have_mem = dbus_connection_add_filter (server_conn,
          server_message_cb, f, NULL);
      g_assert (have_mem);
    }
  else
    {
      g_assert (f->right_server_conn == NULL);
      f->right_server_conn = dbus_connection_ref (server_conn);

      have_mem = dbus_connection_add_filter (server_conn,
          server_message_cb, f, NULL);
      g_assert_true (have_mem);
    }

  test_connection_setup (f->ctx, server_conn);
}

static void
setup (Fixture *f,
       gconstpointer address)
{
  test_timeout_reset (1);

  f->ctx = test_main_context_get ();
  dbus_error_init (&f->e);
  g_queue_init (&f->messages);

  if ((g_str_has_prefix (address, "tcp:") ||
       g_str_has_prefix (address, "nonce-tcp:")) &&
      !test_check_tcp_works ())
    {
      f->skip = TRUE;
      return;
    }

  f->server = dbus_server_listen (address, &f->e);
  assert_no_error (&f->e);
  g_assert (f->server != NULL);

  dbus_server_set_new_connection_function (f->server,
      new_conn_cb, f, NULL);
  test_server_setup (f->ctx, f->server);
}

static void
test_connect (Fixture *f,
    gconstpointer data G_GNUC_UNUSED)
{
  dbus_bool_t have_mem;
  char *address;

  if (f->skip)
    return;

  g_assert (f->left_server_conn == NULL);
  g_assert (f->right_server_conn == NULL);

  address = dbus_server_get_address (f->server);
  g_assert (address != NULL);

  f->left_client_conn = dbus_connection_open_private (address, &f->e);
  assert_no_error (&f->e);
  g_assert (f->left_client_conn != NULL);
  test_connection_setup (f->ctx, f->left_client_conn);

  while (f->left_server_conn == NULL)
    {
      test_progress ('.');
      test_main_context_iterate (f->ctx, TRUE);
    }

  f->right_client_conn = dbus_connection_open_private (address, &f->e);
  assert_no_error (&f->e);
  g_assert (f->right_client_conn != NULL);
  test_connection_setup (f->ctx, f->right_client_conn);

  dbus_free (address);

  while (f->right_server_conn == NULL)
    {
      test_progress ('.');
      test_main_context_iterate (f->ctx, TRUE);
    }

  have_mem = dbus_connection_add_filter (f->right_client_conn,
      right_client_message_cb, f, NULL);
  g_assert (have_mem);
}

static dbus_uint32_t
send_one (Fixture *f,
    const char *member)
{
  dbus_bool_t have_mem;
  dbus_uint32_t serial;
  DBusMessage *outgoing;

  outgoing = dbus_message_new_signal ("/com/example/Hello",
      "com.example.Hello", member);
  g_assert (outgoing != NULL);

  have_mem = dbus_connection_send (f->left_client_conn, outgoing, &serial);
  g_assert (have_mem);
  g_assert (serial != 0);

  dbus_message_unref (outgoing);
  return serial;
}

static void
test_relay (Fixture *f,
    gconstpointer data)
{
  DBusMessage *incoming;

  if (f->skip)
    return;

  test_connect (f, data);

  send_one (f, "First");
  send_one (f, "Second");

  while (g_queue_get_length (&f->messages) < 2)
    {
      test_progress ('.');
      test_main_context_iterate (f->ctx, TRUE);
    }

  g_assert_cmpuint (g_queue_get_length (&f->messages), ==, 2);

  incoming = g_queue_pop_head (&f->messages);
  g_assert_cmpstr (dbus_message_get_member (incoming), ==, "First");
  dbus_message_unref (incoming);

  incoming = g_queue_pop_head (&f->messages);
  g_assert_cmpstr (dbus_message_get_member (incoming), ==, "Second");
  dbus_message_unref (incoming);
}

static DBusPendingCall *
send_method_call (Fixture *f,
                  const char *member,
                  dbus_uint32_t *serial_out)
{
  DBusMessage *outgoing;
  DBusPendingCall *pc;

  outgoing = dbus_message_new_method_call (":right",
                                           "/com/example/Hello",
                                           "com.example.Hello",
                                           member);
  g_assert_nonnull (outgoing);

  if (!dbus_connection_send_with_reply (f->left_client_conn,
                                        outgoing,
                                        &pc,
                                        DBUS_TIMEOUT_INFINITE) ||
      pc == NULL)
    g_error ("OOM");

  if (serial_out != NULL)
    *serial_out = dbus_message_get_serial (outgoing);

  dbus_clear_message (&outgoing);
  return pc;
}

static void
test_call (Fixture *f,
           const void *data)
{
  GQueue replies[2] = { G_QUEUE_INIT, G_QUEUE_INIT };
  DBusMessage *incoming;
  DBusMessage *reply;
  DBusMessage *forgery;
  DBusPendingCall *pcs[2];
  const char *str;
  dbus_bool_t ok;
  dbus_uint32_t serials[2];

  if (f->skip)
    return;

  test_connect (f, data);

  pcs[0] = send_method_call (f, "GetFirst", &serials[0]);
  g_test_message ("first pending call is %p, waiting for serial %u",
                  pcs[0], serials[0]);
  g_assert_false (dbus_pending_call_get_completed (pcs[0]));

  pcs[1] = send_method_call (f, "GetSecond", &serials[1]);
  g_test_message ("second pending call is %p, waiting for serial %u",
                  pcs[1], serials[1]);
  g_assert_false (dbus_pending_call_get_completed (pcs[1]));

  if (!dbus_pending_call_set_notify (pcs[0], pc_enqueue, &replies[0], NULL) ||
      !dbus_pending_call_set_notify (pcs[1], pc_enqueue, &replies[1], NULL))
    g_error ("OOM");

  g_test_message ("Waiting for method calls to be sent...");

  while (g_queue_get_length (&f->messages) < 2)
    {
      test_progress ('.');
      test_main_context_iterate (f->ctx, TRUE);
    }

  g_assert_cmpuint (g_queue_get_length (&f->messages), ==, 2);

  /* Reply to first method call with a success reply,
   * but first try to forge a reply that is a unicast signal */
  incoming = g_queue_pop_head (&f->messages);
  g_assert_cmpstr (dbus_message_get_member (incoming), ==, "GetFirst");

  g_test_message ("Trying to send forged reply as signal");
  forgery = dbus_message_new_signal ("/", "com.example.Evil", "ForgedReply");
  g_assert_nonnull (forgery);
  dbus_message_set_destination (forgery, ":left");
  dbus_message_set_reply_serial (forgery, serials[0]);
  str = "forgery!";

  if (!dbus_message_append_args (forgery,
                                 DBUS_TYPE_STRING, &str,
                                 DBUS_TYPE_INVALID) ||
      !dbus_connection_send (f->right_client_conn, forgery, NULL))
    g_error ("OOM");

  dbus_clear_message (&forgery);

  /* Now send the legitimate reply */
  g_test_message ("Replying to first method call with success");
  str = "first reply";
  reply = dbus_message_new_method_return (incoming);

  if (reply == NULL ||
      !dbus_message_append_args (reply,
                                 DBUS_TYPE_STRING, &str,
                                 DBUS_TYPE_INVALID) ||
      !dbus_connection_send (f->right_client_conn, reply, NULL))
    g_error ("OOM");

  dbus_clear_message (&reply);
  dbus_clear_message (&incoming);

  incoming = g_queue_pop_head (&f->messages);
  g_assert_cmpstr (dbus_message_get_member (incoming), ==, "GetSecond");
  g_test_message ("Replying to second method call with error");
  reply = dbus_message_new_error (incoming,
                                  "com.example.SecondError",
                                  "second error");

  if (reply == NULL ||
      !dbus_connection_send (f->right_client_conn, reply, NULL))
    g_error ("OOM");

  dbus_clear_message (&reply);
  dbus_clear_message (&incoming);

  g_test_message ("Waiting for both pending calls to report ready...");

  while (g_queue_get_length (&replies[0]) < 1 ||
         g_queue_get_length (&replies[1]) < 1)
    {
      test_progress ('.');
      test_main_context_iterate (f->ctx, TRUE);
    }

  g_test_message ("First pending call should have received success");
  reply = g_queue_pop_head (&replies[0]);
  g_assert_cmpint (dbus_message_get_type (reply), ==,
                   DBUS_MESSAGE_TYPE_METHOD_RETURN);
  str = NULL;
  ok = dbus_message_get_args (reply, &f->e,
                              DBUS_TYPE_STRING, &str,
                              DBUS_TYPE_INVALID);
  test_assert_no_error (&f->e);
  g_assert_true (ok);
  g_assert_cmpstr (str, ==, "first reply");
  dbus_clear_message (&reply);

  g_test_message ("Second pending call should have received error");
  reply = g_queue_pop_head (&replies[1]);
  str = NULL;
  g_assert_cmpint (dbus_message_get_type (reply), ==,
                   DBUS_MESSAGE_TYPE_ERROR);
  g_assert_cmpstr (dbus_message_get_error_name (reply), ==,
                   "com.example.SecondError");
  ok = dbus_message_get_args (reply, &f->e,
                              DBUS_TYPE_STRING, &str,
                              DBUS_TYPE_INVALID);
  test_assert_no_error (&f->e);
  g_assert_true (ok);
  g_assert_cmpstr (str, ==, "second error");
  dbus_clear_message (&reply);

  dbus_clear_pending_call (&pcs[0]);
  dbus_clear_pending_call (&pcs[1]);

  g_test_message ("There should be no extraneous messages");
  g_assert_cmpint (g_queue_get_length (&f->messages), ==, 0);
  g_assert_cmpint (g_queue_get_length (&replies[0]), ==, 0);
  g_assert_cmpint (g_queue_get_length (&replies[1]), ==, 0);
}

/* An arbitrary number of messages */
#define MANY 8192

static void
test_limit (Fixture *f,
    gconstpointer data)
{
  DBusMessage *incoming;
  guint i;

  if (f->skip)
    return;

  test_connect (f, data);

  /* This was an attempt to reproduce fd.o #34393. It didn't work. */
  g_test_bug ("34393");
  dbus_connection_set_max_received_size (f->left_server_conn, 1);
  test_main_context_iterate (f->ctx, TRUE);

  for (i = 0; i < MANY; i++)
    {
      gchar *buf = g_strdup_printf ("Message%u", i);

      send_one (f, buf);
      g_free (buf);
    }

  i = 0;

  while (i < MANY)
    {
      while (g_queue_is_empty (&f->messages))
        {
          test_main_context_iterate (f->ctx, TRUE);
        }

      while ((incoming = g_queue_pop_head (&f->messages)) != NULL)
        {
          i++;
          dbus_message_unref (incoming);
        }
    }
}

static void
teardown (Fixture *f,
    gconstpointer data G_GNUC_UNUSED)
{
  if (f->left_client_conn != NULL)
    {
      test_connection_shutdown(NULL, f->left_client_conn);
      dbus_connection_close (f->left_client_conn);
      dbus_connection_unref (f->left_client_conn);
      f->left_client_conn = NULL;
    }

  if (f->right_client_conn != NULL)
    {
      test_connection_shutdown(NULL, f->right_client_conn);
      dbus_connection_close (f->right_client_conn);
      dbus_connection_unref (f->right_client_conn);
      f->right_client_conn = NULL;
    }

  if (f->left_server_conn != NULL)
    {
      test_connection_shutdown(NULL, f->left_server_conn);
      dbus_connection_close (f->left_server_conn);
      dbus_connection_unref (f->left_server_conn);
      f->left_server_conn = NULL;
    }

  if (f->right_server_conn != NULL)
    {
      test_connection_shutdown(NULL, f->right_server_conn);
      dbus_connection_close (f->right_server_conn);
      dbus_connection_unref (f->right_server_conn);
      f->right_server_conn = NULL;
    }

  if (f->server != NULL)
    {
      test_server_shutdown (f->ctx, f->server);
      dbus_server_unref (f->server);
      f->server = NULL;
    }

  test_main_context_unref (f->ctx);
}

int
main (int argc,
    char **argv)
{
  int ret;

  test_init (&argc, &argv);

  g_test_add ("/connect/tcp", Fixture, "tcp:host=127.0.0.1", setup,
      test_connect, teardown);
  g_test_add ("/relay/tcp", Fixture, "tcp:host=127.0.0.1", setup,
      test_relay, teardown);
  g_test_add ("/call/tcp", Fixture, "tcp:host=127.0.0.1", setup,
      test_call, teardown);
  g_test_add ("/limit/tcp", Fixture, "tcp:host=127.0.0.1", setup,
      test_limit, teardown);

#ifdef DBUS_UNIX
  g_test_add ("/connect/unix", Fixture, "unix:tmpdir=/tmp", setup,
      test_connect, teardown);
  g_test_add ("/relay/unix", Fixture, "unix:tmpdir=/tmp", setup,
      test_relay, teardown);
  g_test_add ("/call/unix", Fixture, "unix:tmpdir=/tmp", setup,
      test_call, teardown);
  g_test_add ("/limit/unix", Fixture, "unix:tmpdir=/tmp", setup,
      test_limit, teardown);
#endif

  ret = g_test_run ();
  dbus_shutdown ();
  return ret;
}
