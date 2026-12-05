<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<html xmlns:v>
<head>
<meta http-equiv="X-UA-Compatible" content="IE=Edge"/>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta HTTP-EQUIV="Pragma" CONTENT="no-cache">
<meta HTTP-EQUIV="Expires" CONTENT="-1">
<link rel="shortcut icon" href="images/favicon.png">
<link rel="icon" href="images/favicon.png">
<title><#Web_Title#> - <#menu5_6_4#></title>
<link rel="stylesheet" type="text/css" href="index_style.css"> 
<link rel="stylesheet" type="text/css" href="form_style.css">
<link rel="stylesheet" type="text/css" href="other.css">

<script type="text/javascript" src="/state.js"></script>
<script type="text/javascript" src="/help.js"></script>
<script type="text/javascript" src="/general.js"></script>
<script type="text/javascript" src="/popup.js"></script>
<script language="JavaScript" type="text/javascript" src="/js/jquery.js"></script>
<script>

var varload = 0;
var lan_ipaddr = '<% nvram_get("lan_ipaddr"); %>';
var ddns_enable = '<% nvram_get("ddns_enable_x"); %>';	//0: disable, 1: enable
var ddns_server = '<% nvram_get("ddns_server_x"); %>';	//WWW.ASUS.COM

function initial(){
	show_menu();
	if(ddns_enable == 1 && ddns_server == "WWW.ASUS.COM")
		document.getElementById("transfer_ddns_field").style.display = "";
	else
		document.getElementById("transfer_ddns_field").style.display = "none";

	document.form.file.onchange = function() {
		uploadSetting();
	};

	if(!bwdpi_support){
		$("#factorydefault_hint").attr("onclick", "").unbind("click");
		$("#factorydefault_hint").attr("onclick", "openHint(19, 1);");
		$("#restoreInit_div").css("display", "none");
		$("#restoreInit").attr("disabled", "disabled");
		$("#restoreInit").prop("checked", false);
	}
	ngb_init();
}

function restoreRule(_flag){
	var alert_string = "<#Setting_factorydefault_hint1#>";
	if($('#restoreInit').prop("checked") && bwdpi_support)
		alert_string = "<#Setting_initialize_hint1#>";

	if(lan_ipaddr != '<% nvram_default_get("lan_ipaddr"); %>')
		alert_string += "<#Setting_factorydefault_iphint#>\n\n".replace("192.168.1.1", '<% nvram_default_get("lan_ipaddr"); %>');

	alert_string += "<#Setting_factorydefault_hint2#>";
	if(confirm(alert_string)){
		document.form.action1.blur();
		if($('#restoreInit').prop("checked") && bwdpi_support)
			document.restoreform.action_mode.value = "restore_erase";
		else
			document.restoreform.action_mode.value = "Restore";
		showtext(document.getElementById("loading_block2"), "<#SAVE_restart_desc#>");
		document.getElementById('loading_block3').style.display = "none";
		showLoading();
		document.restoreform.submit();
	}
	else
		return false;
}

function saveSetting(mode){
	var flag = 0;
	var remove_passwd = 0;
	if(ddns_enable == 1 && ddns_server != "WWW.ASUS.COM"){
		flag = 1;
	}
	else{	//ASUS DDNS
		flag = document.getElementById("transfer_ddns").checked ? 1 : 0;
	}
	remove_passwd = document.getElementById("remove_passwd").checked ? 1 : 0;

	location.href='Settings_'+productid+'.CFG?path=' + flag+'&remove_passwd='+remove_passwd;
}

function uploadSetting(){
	var file_obj = document.form.file;
	var file_obj_name = file_obj.value.toUpperCase();
	
	if(file_obj_name == ""){
		alert("<#JS_fieldblank#>");
		file_obj.focus();
	}
	else if(file_obj_name.length < 6 ||
					file_obj_name.lastIndexOf(".CFG")  < 0 || 
					file_obj_name.lastIndexOf(".CFG") != (file_obj_name.length)-4){		
		alert("<#Setting_upload_hint#>");
		file_obj.focus();
	}
	else{		
		disableCheckChangedStatus();
		showtext(document.getElementById("loading_block2"), "<#SET_ok_desc#>");
		document.getElementById('loading_block3').style.display = "none";
		document.form.submit();
	}	
}

var dead = 0;
function detect_httpd(){

	$.ajax({
    		url: '/httpd_check.xml',
    		dataType: 'xml',
				timeout: 1500,
    		error: function(xhr){
    				dead++;
    				if(dead < 6){
    						setTimeout("detect_httpd();", 1000);
    				}else{
    						document.getElementById('loading_block1').style.display = "none";
    						document.getElementById('loading_block2').style.display = "none";
    						document.getElementById('loading_block3').style.display = "";
						/*if(findasus_support){
    							document.getElementById('loading_block3').innerHTML = "<div><#OP_AP_hint#></div>";
						}else{*/
							document.getElementById('loading_block3').innerHTML = "<div><#Main_alert_proceeding_desc3#>.<#LANConfig_ChangedLANIP#></div>";
						//}
							
    				}
    		},

    		success: function(){
    				setTimeout("hideLoadingBar();",1000);
    				location.href = "/";
  			}
  		});
}
function selectSetting() {
	document.form.file.click();
}

/* Blue Cave NG: scheduled settings backup (rc/backup.c, `ngbackup`) */
var ngb = <% ngbackup_list(); %>;
var ngb_cfg = {
	enable: "<% nvram_get("backup_enable"); %>",
	freq: "<% nvram_get("backup_freq"); %>",
	day: "<% nvram_get("backup_day"); %>",
	hour: "<% nvram_get("backup_hour"); %>",
	min: "<% nvram_get("backup_min"); %>",
	dir: "<% nvram_get("backup_dir"); %>",
	keep: "<% nvram_get("backup_keep"); %>",
	jffs: "<% nvram_get("backup_jffs"); %>"
};
var ngb_errors = {
	2: "Invalid backup name.",
	3: "The backup directory is not available (USB disk unplugged or JFFS not mounted?).",
	4: "This backup no longer exists.",
	5: "This file is not a settings file.",
	6: "This backup was made on another model and cannot be restored here.",
	7: "This backup has no JFFS tarball.",
	8: "The JFFS tarball of this backup is damaged or would write outside /jffs.",
	9: "A backup or restore is running, try again in a moment.",
	10: "JFFS is not mounted."
};

function ngb_esc(v){
	return String(v).replace(/[&<>"']/g, function(c){ return "&#" + c.charCodeAt(0) + ";"; });
}

function ngb_size(b){
	if(b < 0) return "-";
	if(b < 1024) return b + " B";
	if(b < 1048576) return (b / 1024).toFixed(1) + " KB";
	return (b / 1048576).toFixed(1) + " MB";
}

function ngb_when(id){
	var m = id.match(/_(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})$/);
	return m ? (m[1] + "-" + m[2] + "-" + m[3] + " " + m[4] + ":" + m[5] + ":" + m[6]) : id;
}

function ngb_show_sched(){
	var on = document.getElementById("ngb_enable_1").checked;
	var weekly = document.getElementById("ngb_freq").value == "1";
	document.getElementById("ngb_sched_tr").style.display = on ? "" : "none";
	document.getElementById("ngb_day").style.display = weekly ? "" : "none";
}

function ngb_render(){
	var st = document.getElementById("ngb_status");
	var html = "";
	var m = (ngb.status || "").match(/^([01]) (\S+ \S+) (.*)$/);

	if(ngb.running)
		html += "<div style='color:#FFCC00;'>A backup or restore is running...</div>";
	if(m)
		html += "<div" + (m[1] == "1" ? "" : " style='color:#FF5555;'") + ">" + ngb_esc(m[2] + ": " + m[3]) + "</div>";
	else if(!ngb.running)
		html += "<div>No backup made since the last reboot.</div>";
	if(!ngb.ok)
		html += "<div style='color:#FF5555;'>Backup directory: " + ngb_esc(ngb.err || "not available") + "</div>";
	else if(typeof ngb.free != "undefined")
		html += "<div>" + ngb_esc(ngb.dir) + ": " + ngb_size(ngb.free * 1024) + " free</div>";
	st.innerHTML = html;

	var rows = "<tr><th width='34%'>Backup</th><th width='16%'>Settings</th><th width='16%'>JFFS</th><th>Restore</th></tr>";
	if(!ngb.items || ngb.items.length == 0)
		rows += "<tr><td colspan='4' style='color:#FFCC00;'>No backups in this directory.</td></tr>";
	else{
		for(var i = 0; i < ngb.items.length; i++){
			var it = ngb.items[i];
			rows += "<tr><td>" + ngb_esc(ngb_when(it.id)) + (it.own ? "" : "<br><span style='color:#FFCC00;'>other model</span>") + "</td>";
			rows += "<td>" + ngb_size(it.cfg) + "</td><td>" + ngb_size(it.jffs) + "</td><td>";
			if(it.own && it.cfg > 0){
				rows += "<input type='button' class='button_gen' value='<#CTL_restore#>' onclick='ngb_restore(" + i + ");'>";
				if(it.jffs > 0)
					rows += "<br><label><input type='checkbox' id='ngb_rsjffs_" + i + "'>also JFFS</label>";
			}
			rows += "</td></tr>";
		}
	}
	document.getElementById("ngb_list").innerHTML = rows;

	if(ngb.running)
		setTimeout(ngb_refresh, 3000);
}

function ngb_refresh(){
	$.ajax({
		url: "/ajax_ngbackup.asp",
		dataType: "script",
		timeout: 5000,
		error: function(){ setTimeout(ngb_refresh, 5000); },
		success: function(){ ngb_render(); }
	});
}

function ngb_init(){
	document.getElementById(ngb_cfg.enable == "1" ? "ngb_enable_1" : "ngb_enable_0").checked = true;
	document.getElementById(ngb_cfg.jffs == "0" ? "ngb_jffs_0" : "ngb_jffs_1").checked = true;
	document.getElementById("ngb_freq").value = (ngb_cfg.freq == "1") ? "1" : "0";
	document.getElementById("ngb_day").value = ngb_cfg.day;
	document.getElementById("ngb_hour").value = ngb_cfg.hour;
	document.getElementById("ngb_min").value = ngb_cfg.min;
	document.getElementById("ngb_dir").value = ngb_cfg.dir;
	document.getElementById("ngb_keep").value = ngb_cfg.keep;
	ngb_show_sched();
	ngb_render();
}

function ngb_int(id, lo, hi){
	var o = document.getElementById(id);
	var v = o.value.replace(/^\s+|\s+$/g, "");
	if(!/^\d{1,2}$/.test(v) || parseInt(v, 10) < lo || parseInt(v, 10) > hi){
		alert("<#JS_validrange#> " + lo + " <#JS_validrange_to#> " + hi);
		o.focus();
		return null;
	}
	return String(parseInt(v, 10));
}

function ngb_submit(run){
	var f = document.ngbform;
	var dir = document.getElementById("ngb_dir").value.replace(/^\s+|\s+$/g, "").replace(/\/+$/, "");
	var h, m, k;

	if((h = ngb_int("ngb_hour", 0, 23)) == null || (m = ngb_int("ngb_min", 0, 59)) == null || (k = ngb_int("ngb_keep", 1, 30)) == null)
		return;
	if(!/^\/(jffs|tmp\/mnt|mnt)\/[^"'\\`*?\[\]$]+$/.test(dir) || /(^|\/)\.\.?(\/|$)/.test(dir.substring(1)) || dir.length > 200){
		alert("The backup directory must be below /jffs/ or a USB disk (/tmp/mnt/<disk>/...), without quotes, wildcards or ..");
		document.getElementById("ngb_dir").focus();
		return;
	}
	f.backup_enable.value = document.getElementById("ngb_enable_1").checked ? "1" : "0";
	f.backup_freq.value = document.getElementById("ngb_freq").value;
	f.backup_day.value = document.getElementById("ngb_day").value;
	f.backup_hour.value = h;
	f.backup_min.value = m;
	f.backup_dir.value = dir;
	f.backup_keep.value = k;
	f.backup_jffs.value = document.getElementById("ngb_jffs_1").checked ? "1" : "0";
	f.action_script.value = run ? "restart_backup;run_backup" : "restart_backup";
	f.action_wait.value = run ? "4" : "2";
	showLoading();
	f.submit();
}

function ngb_restore(i){
	var it = ngb.items[i];
	var cb = document.getElementById("ngb_rsjffs_" + i);
	var jffs = (cb && cb.checked) ? 1 : 0;
	var msg = "Restore the settings saved " + ngb_when(it.id) + "?\n\n" +
		"The current settings are replaced" + (jffs ? " and the files in the backup are written back to /jffs" : "") +
		", then the router reboots.";

	if(!confirm(msg))
		return;
	document.ngbrsform.backup_rs_id.value = it.id;
	document.ngbrsform.backup_rs_jffs.value = jffs;
	disableCheckChangedStatus();
	showtext(document.getElementById("loading_block2"), "<#SET_ok_desc#>");
	document.getElementById('loading_block3').style.display = "none";
	document.ngbrsform.submit();
}

/* called from the hidden frame when `ngbackup check` refused the restore */
function ngb_restore_failed(code){
	alert(ngb_errors[code] || ("The backup cannot be restored (error " + code + ")."));
	ngb_refresh();
}
</script>
</head>

<body onload="initial();">
<div id="TopBanner"></div>

<div id="LoadingBar" class="popup_bar_bg">
<table cellpadding="5" cellspacing="0" id="loadingBarBlock" class="loadingBarBlock" align="center">
	<tr>
		<td height="80">
		<div id="loading_block1" class="Bar_container">
			<div id="proceeding_img_text"></div>
			<div id="proceeding_img"></div>
		</div>
		<div id="loading_block2" style="margin:5px auto; width:85%;"></div>
		<div id="loading_block3" style="margin:5px auto; width:85%; font-size:12pt;"></div>	
		</td>
	</tr>
</table>
<!--[if lte IE 6.5]><iframe class="hackiframe"></iframe><![endif]-->
</div>
<div id="hiddenMask" class="popup_bg">
	<table cellpadding="5" cellspacing="0" id="dr_sweet_advise" class="dr_sweet_advise" align="center">
		<tr>
		<td>
			<div class="drword" id="drword"><#Main_alert_proceeding_desc4#> <#Main_alert_proceeding_desc1#>...
				<br/>
				<br/>
		    </div>
		  <div class="drImg"><img src="images/alertImg.png"></div>
			<div style="height:70px; "></div>
		</td>
		</tr>
	</table>
<!--[if lte IE 6.5]><iframe class="hackiframe"></iframe><![endif]-->
</div>
<div id="Loading" class="popup_bg"></div>
<!--for uniform show, useless but have exist-->

<iframe name="hidden_frame" id="hidden_frame" src="" width="0" height="0" frameborder="0"></iframe>

<form method="post" name="form" action="upload.cgi" target="hidden_frame" enctype="multipart/form-data">
<input type="hidden" name="action_mode" value="">
<input type="hidden" name="action_script" value="">
<input type="hidden" name="action_wait" value="">
<input type="hidden" name="productid" value="<% nvram_get("productid"); %>">
<input type="hidden" name="current_page" value="Advanced_SettingBackup_Content.asp">
<input type="hidden" name="next_page" value="Advanced_SettingBackup_Content.asp">
<input type="hidden" name="preferred_lang" id="preferred_lang" value="<% nvram_get("preferred_lang"); %>">
<input type="hidden" name="firmver" value="<% nvram_get("firmver"); %>">

<table class="content" align="center" cellpadding="0" cellspacing="0">
	<tr>
		<td width="17">&nbsp;</td>
		<td valign="top" width="202">				
			<div  id="mainMenu"></div>	
			<div  id="subMenu"></div>		
		</td>				
		
	    <td valign="top">
			<div id="tabMenu" class="submenuBlock"></div>
			<!--===================================Beginning of Main Content===========================================-->
			<table width="98%" border="0" align="left" cellpadding="0" cellspacing="0">
				<tr>
					<td align="left" valign="top" >  
						<table width="760px" border="0" cellpadding="5" cellspacing="0" class="FormTitle" id="FormTitle">
							<tbody>
								<tr>
			  						<td bgcolor="#4D595D" valign="top">
				  						<div>&nbsp;</div>
				  						<div class="formfonttitle"><#menu5_6#> - <#menu5_6_4#></div>
										<div style="margin:10px 0 10px 5px;" class="splitLine"></div>
										<div class="formfontdesc"><#Setting_save_upload_desc#></div>
										<table width="100%" border="1" align="center" cellpadding="6" cellspacing="0" bordercolor="#6b8fa3"  class="FormTable">
	          								<tr>
	            								<th width="25%" align="right">
											<a id="factorydefault_hint" class="hintstyle"  href="javascript:void(0);" onclick="openHint(19,4)"><#Setting_factorydefault_itemname#></a>
	            								</th>
	            								<td colspan = "4">
													<div style="float:left;">
														<input class="button_gen" onclick="restoreRule('restore');" type="button" value="<#CTL_restore#>" name="action1" />
													</div>
													<div id="restoreInit_div">
														<div style="float:left;margin-left:5px;">
															<input type="checkbox" id="restoreInit">
														</div>
														<div style="float:left;width:65%;">
															<span><label for="restoreInit"><#Setting_initialize_desc#></label></span>
														</div>
													</div>
													<input type="hidden" name="wl_gmode_protection_x" value="<% nvram_get("wl_gmode_protection_x"); %>" />
	              								</td>
	          								</tr>
											<tr>
												<th align="right" style="border-bottom:none">
													<a class="hintstyle"  href="javascript:void(0);" onclick="openHint(19,2)"><#Setting_save_itemname#></a>
												</th>
												<td>
													<div style="float:left;display:table-cell">
														<input class="button_gen" onclick="saveSetting('Router');" type="button" value="<#Setting_save_itemname#>" name="action2" />
													</div>
													<div style="display:table-cell">
														<div id="remove_passwd_field" style="display:table-row">
															<div style="float:left;margin-left:5px;">
																<input id="remove_passwd" type="checkbox">
															</div>
															<div style="float:left;width:80%;">
																<span><label for="remove_passwd"><#Setting_remove_passwd#></span></label>
															</div>
														</div>
														<div id="transfer_ddns_field" style="display:table-row">
															<div style="float:left;margin-left:5px;">
																<input id="transfer_ddns" type="checkbox">
															</div>
															<div style="float:left;width:80%;">
																<span><label for="transfer_ddns"><#DDNS_transfer#></span></label>
															</div>
														</div>
													</div>
												</td>
											</tr>
											<tr>
												<th align="right">
													<a class="hintstyle" href="javascript:void(0);" onclick="openHint(19,3)"><#Setting_upload_itemname#></a>
												</th>
												<td colspan = "4">
													<div style="margin-left:-10px;">
														<table>
															<tr>
																<td style="border:0px">
																	<input type="button" class="button_gen" onclick="selectSetting();" value="<#CTL_upload#>"/>
																</td>
																<td style="display:none;">
																	<input type="file" name="file" class="input" style="color:#FFCC00;"/>
																</td>
															</tr>
														</table>
													</div>
												</td>
											</tr>
										</table>

										<div style="margin:15px 0 10px 5px;" class="splitLine"></div>
										<div class="formfontdesc">Scheduled backup: saves the settings (the same file as <b><#Setting_save_itemname#></b>, including passwords) and, optionally, the files in JFFS, to a directory on JFFS or on a USB disk. Logs, traffic databases, signature files and Entware are left out of the JFFS tarball. Backups are written with owner-only permissions; a USB disk shared over Samba, FTP or AiCloud exposes them to its users.</div>
										<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" bordercolor="#6b8fa3" class="FormTable">
											<thead>
												<tr><td colspan="2">Scheduled settings backup</td></tr>
											</thead>
											<tr>
												<th width="30%">Enable scheduled backup</th>
												<td>
													<input type="radio" name="ngb_enable" id="ngb_enable_1" class="input" value="1" onclick="ngb_show_sched();"><label for="ngb_enable_1"><#checkbox_Yes#></label>
													<input type="radio" name="ngb_enable" id="ngb_enable_0" class="input" value="0" onclick="ngb_show_sched();"><label for="ngb_enable_0"><#checkbox_No#></label>
												</td>
											</tr>
											<tr id="ngb_sched_tr">
												<th>Schedule</th>
												<td>
													<select id="ngb_freq" class="input_option" onchange="ngb_show_sched();">
														<option value="0">Daily</option>
														<option value="1">Weekly</option>
													</select>
													<select id="ngb_day" class="input_option">
														<option value="0">Sunday</option>
														<option value="1">Monday</option>
														<option value="2">Tuesday</option>
														<option value="3">Wednesday</option>
														<option value="4">Thursday</option>
														<option value="5">Friday</option>
														<option value="6">Saturday</option>
													</select>
													at <input type="text" id="ngb_hour" class="input_3_table" maxlength="2" autocorrect="off" autocapitalize="off">
													: <input type="text" id="ngb_min" class="input_3_table" maxlength="2" autocorrect="off" autocapitalize="off">
													<span style="color:#FFCC00;">(router time)</span>
												</td>
											</tr>
											<tr>
												<th>Backup directory</th>
												<td>
													<input type="text" id="ngb_dir" class="input_32_table" maxlength="200" autocorrect="off" autocapitalize="off">
													<div style="color:#FFCC00;">/jffs/backups (default), or a folder on a USB disk such as /tmp/mnt/sda1/router-backup. JFFS keeps at least 1 MB free.</div>
												</td>
											</tr>
											<tr>
												<th>Backups to keep</th>
												<td><input type="text" id="ngb_keep" class="input_3_table" maxlength="2" autocorrect="off" autocapitalize="off"> (1 - 30)</td>
											</tr>
											<tr>
												<th>Include JFFS files</th>
												<td>
													<input type="radio" name="ngb_jffs" id="ngb_jffs_1" class="input" value="1"><label for="ngb_jffs_1"><#checkbox_Yes#></label>
													<input type="radio" name="ngb_jffs" id="ngb_jffs_0" class="input" value="0"><label for="ngb_jffs_0"><#checkbox_No#></label>
												</td>
											</tr>
											<tr>
												<th>Last result</th>
												<td id="ngb_status"></td>
											</tr>
										</table>
										<div class="apply_gen">
											<input class="button_gen" onclick="ngb_submit(0);" type="button" value="<#CTL_apply#>"/>
											<input class="button_gen" onclick="ngb_submit(1);" type="button" value="Back up now"/>
										</div>
										<table width="100%" border="1" align="center" cellpadding="4" cellspacing="0" class="FormTable_table" id="ngb_list"></table>
									</td>
								</tr>
							</tbody>
						</table>
					</td>
	        	</tr>
			</table>		
		</td>
    	<td width="10" align="center" valign="top">&nbsp;</td>
	</tr>
</table>
</form>

<div id="footer"></div>

<form method="post" name="restoreform" action="apply.cgi" target="hidden_frame">
<input type="hidden" name="action_mode" value="Restore">
<input type="hidden" name="next_page" value="">
</form>
<form method="post" name="ngbform" action="/start_apply.htm" target="hidden_frame">
<input type="hidden" name="current_page" value="Advanced_SettingBackup_Content.asp">
<input type="hidden" name="next_page" value="Advanced_SettingBackup_Content.asp">
<input type="hidden" name="action_mode" value="apply">
<input type="hidden" name="action_script" value="restart_backup">
<input type="hidden" name="action_wait" value="2">
<input type="hidden" name="backup_enable" value="">
<input type="hidden" name="backup_freq" value="">
<input type="hidden" name="backup_day" value="">
<input type="hidden" name="backup_hour" value="">
<input type="hidden" name="backup_min" value="">
<input type="hidden" name="backup_dir" value="">
<input type="hidden" name="backup_keep" value="">
<input type="hidden" name="backup_jffs" value="">
</form>
<form method="post" name="ngbrsform" action="apply.cgi" target="hidden_frame">
<input type="hidden" name="action_mode" value="ngbackup_restore">
<input type="hidden" name="backup_rs_id" value="">
<input type="hidden" name="backup_rs_jffs" value="0">
</form>
</body>
</html>
