// Nick bundled family signatures — https://github.com/volexity/threat-intel
//
// Retrieved through YARA Forge release 20261206 (https://github.com/YARAHQ/yara-forge)
// and selected by Scripts/import_family_rules.py.
//
// License: BSD-2-Clause (https://opensource.org/license/bsd-2-clause). Full text: Rules/families/LICENSES/volexity.txt
// Rule authorship and references are preserved in each rule's metadata.

rule VOLEXITY_Apt_Malware_Macos_Lightspy_Orchestrator_Decoded_Log_Strings : BRAZENBAMBOO FILE
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L26-L64"
		license = "BSD-2-Clause"
		description = "Detects the decoded LIGHTSPY orchestrator used for macOS samples. This is the core component of the malware that loads and executes the malicious plugins. This rule focuses on the unique log strings present in the binary."
		author = "threatintel@volexity.com"
		id = "350ae9ed-0062-5281-a9fb-6b0409d30289"
		date = "2024-02-20"
		modified = "2024-07-03"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L26-L64"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "0f66a4daba647486d2c9d838592cba298df2dbf38f2008b6571af8a562bc306c"
		logic_hash = "831b0261bd3ccbeeea65c789125a015e1169219acd1d093cedec0e3a68ec17d5"
		score = 75
		quality = 80
		tags = "BRAZENBAMBOO, FILE, FILE"
		os = "darwin"
		os_arch = "all"
		scan_context = "file"
		rule_id = 10254
		version = 2

	strings:
		$s1 = "+[Db updateTable:]"
		$s2 = "[%s][%s][%d]Enter createConfigTable"
		$s3 = "+[DbConfig"
		$s4 = "[%s][%s][%d]Init Db ERROR"
		$s5 = "Enter Start!!!!!" fullword
		$s6 = "select * from t_config where key=\"%@\""
		$s7 = "+[DeviceID"
		$s8 = "***********Enter LoadPluginList*************" fullword
		$s9 = "***********Leave LoadPluginList*************" fullword
		$s10 = "+[PluginAdapter"
		$s11 = "Load Plugin List error!" fullword
		$s12 = "[%s][%s][%d]down load file err:%@"
		$s13 = "+[DbCommandPlan"
		$s14 = "select * from t_command_plan"
		$s15 = "[%s][%s][%d]****seek=%zu****" fullword
		$s16 = "+[LightLog" fullword
		$s17 = "[%s][%s][%d]*******start sendCommnadOver*****************"

	condition:
		(uint32(0) == 0xfeedface or uint32(0) == 0xfeedfacf or uint32(0) == 0xcefaedfe or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabf or uint32(0) == 0xbfbafeca) and (
uint32( 0 ) == 0xfeedfacf and 4 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Macos_Lightspy_Lightloader_Decoded : BRAZENBAMBOO FILE
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L113-L147"
		license = "BSD-2-Clause"
		description = "Detects the decoded LIGHTSPYLOADER used for macOS samples. Based on the strings this seems to contain substantial copy and paste from a previous malware loader related to IRC."
		author = "threatintel@volexity.com"
		id = "fc4f87be-02a7-5cd7-a336-61e1cdb9a251"
		date = "2024-02-20"
		modified = "2024-07-03"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L113-L147"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "24cf61f172c94943079970af57f25ae50fee5f54797be045ef6eeeaefeaf4582"
		logic_hash = "17f46d327822b78268537b2c9d54d685c25c500fa0205b18f6572f72e1a614da"
		score = 75
		quality = 80
		tags = "BRAZENBAMBOO, FILE, FILE"
		os = "darwin"
		os_arch = "all"
		scan_context = "file"
		rule_id = 10252
		version = 3

	strings:
		$s1 = "macircloader"
		$s2 = "IrcFrameworkInfo"
		$s3 = "-[FrameworkLoader"
		$s4 = "downloadFramework:]"
		$s5 = "onDownloadVersionFileFinished:path:]"
		$s6 = "unloadFrameworkInternal]"
		$s7 = "loadFrameworkInternalFromPath:]"
		$s8 = "moveFrameworkFile:]"
		$s9 = "\"fileName\"@\"NSString\""
		$s10 = "dlclose framework error: %s"
		$dev1 = "/Users/air/work/znf_ios/mac/frame/macircloader/macircloader/Downloader.mm"

	condition:
		(uint32(0) == 0xfeedface or uint32(0) == 0xfeedfacf or uint32(0) == 0xcefaedfe or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabf or uint32(0) == 0xbfbafeca) and (
uint32( 0 ) == 0xfeedfacf and $dev1 or 4 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Macos_Lightspy_Plist : BRAZENBAMBOO FILE
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L148-L172"
		license = "BSD-2-Clause"
		description = "Detects the plist file created by the macOS variant of LIGHTSPY as part of its execution."
		author = "threatintel@volexity.com"
		id = "f99d86eb-6cbd-554c-9bcd-9060763d0ac2"
		date = "2024-02-20"
		modified = "2024-07-03"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L148-L172"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "23d0b9ae73145106cffe56719526801e024092cd6d25b9628ae3d9995b0b5395"
		logic_hash = "e30df6118889235a8a7ad094f121e7dd470a89a12c401951a400971127f50723"
		score = 75
		quality = 80
		tags = "BRAZENBAMBOO, FILE, FILE"
		os = "darwin"
		os_arch = "all"
		scan_context = "file"
		rule_id = 10251
		version = 2

	strings:
		$s1 = "com.apple.update_tmp_agent"
		$s2 = "/Applications/AppleUpdates/update"
		$s3 = "<key>RunAtLoad</key>"

	condition:
		filesize < 1KB and all of ( $s* )
}

rule VOLEXITY_Apt_Malware_Macos_Reloadext_Installer : STORMBAMBOO FILE MEMORY
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L37-L62"
		license = "BSD-2-Clause"
		description = "Detect the RELOADEXT installer."
		author = "threatintel@volexity.com"
		id = "c65ea2b5-ab98-5693-92ea-05c0f1ea1e5b"
		date = "2024-02-23"
		modified = "2024-08-02"
		reference = "TIB-20240227"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L37-L62"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "07e3b067dc5e5de377ce4a5eff3ccd4e6a2f1d7a47c23fe06b1ededa7aed1ab3"
		logic_hash = "8688796839202d95ded15e10262a7a7c7cbbae4a332b60305402e5984005d452"
		score = 75
		quality = 80
		tags = "STORMBAMBOO, FILE, MEMORY"
		os = "darwin"
		os_arch = "all"
		scan_context = "file,memory"
		rule_id = 10281
		version = 2

	strings:
		$str1 = "/CustomPlug1n/"
		$str2 = "Chrome NOT installed."
		$str3 = "-f force kill Chrome"
		$str4 = "/*} &&cp -rf ${"

	condition:
		3 of them
}

rule VOLEXITY_Apt_Malware_Macos_Gimmick : STORMBAMBOO FILE MEMORY
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L112-L170"
		license = "BSD-2-Clause"
		description = "Detects the macOS port of the GIMMICK malware."
		author = "threatintel@volexity.com"
		id = "3d485788-4aab-511b-a49e-5dc09d1950a9"
		date = "2021-10-18"
		modified = "2024-08-02"
		reference = "https://www.volexity.com/blog/2022/03/22/storm-cloud-on-the-horizon-gimmick-malware-strikes-at-macos/"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L112-L170"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "2a9296ac999e78f6c0bee8aca8bfa4d4638aa30d9c8ccc65124b1cbfc9caab5f"
		logic_hash = "00fba9df2212874a45d44b3d098a7b76c97fcd53ff083c76b784d2b510a4a467"
		score = 75
		quality = 78
		tags = "STORMBAMBOO, FILE, MEMORY"
		os = "darwin"
		os_arch = "all"
		scan_context = "file,memory"
		rule_id = 6022
		version = 8

	strings:
		$s1 = "http://cgi1.apnic.net/cgi-bin/my-ip.php --connect-timeout 10 -m 20" wide ascii
		$json1 = "base_json" ascii wide
		$json2 = "down_json" ascii wide
		$json3 = "upload_json" ascii wide
		$json4 = "termin_json" ascii wide
		$json5 = "request_json" ascii wide
		$json6 = "online_json" ascii wide
		$json7 = "work_json" ascii wide
		$msg1 = "bash_pid: %d, FDS_CHILD: %d, FDS_PARENT: %d" ascii wide
		$msg2 = "pid %d is dead" ascii wide
		$msg3 = "exit with code %d" ascii wide
		$msg4 = "recv signal %d" ascii wide
		$cmd1 = "ReadCmdQueue" ascii wide
		$cmd2 = "read_cmd_server_timer" ascii wide
		$cmd3 = "enableProxys" ascii wide
		$cmd4 = "result_block" ascii wide
		$cmd5 = "createDirLock" ascii wide
		$cmd6 = "proxyLock" ascii wide
		$cmd7 = "createDirTmpItem" ascii wide
		$cmd8 = "dowfileLock" ascii wide
		$cmd9 = "downFileTmpItem" ascii wide
		$cmd10 = "filePathTmpItem" ascii wide
		$cmd11 = "uploadItems" ascii wide
		$cmd12 = "downItems" ascii wide
		$cmd13 = "failUploadItems" ascii wide
		$cmd14 = "failDownItems" ascii wide
		$cmd15 = "downloadCmds" ascii wide
		$cmd16 = "uploadFiles" ascii wide
		$cmd17 = "bash callback...." ascii wide

	condition:
		$s1 or 5 of ( $json* ) or 3 of ( $msg* ) or 9 of ( $cmd* )
}

rule VOLEXITY_Apt_Malware_Macos_Noknok_Stage_1 : CHARMINGCYPRESS FILE
{
	meta:
		class = "behavior"
		severity = "MEDIUM"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-02-13 CharmingCypress/rules.yar#L189-L220"
		license = "BSD-2-Clause"
		description = "Detects first script used to fetch NOKNOK payload from a server and execute it."
		author = "threatintel@volexity.com"
		id = "b03f86b7-271d-5c1f-bcaa-d2e253e70d32"
		date = "2023-10-25"
		modified = "2023-10-27"
		reference = "https://www.proofpoint.com/us/blog/threat-insight/welcome-new-york-exploring-ta453s-foray-lnks-and-mac-malware"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-02-13 CharmingCypress/rules.yar#L189-L220"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "1690cff04de44a26440d4fd15d0a0c11f64d3db670607ef658938690436b6636"
		logic_hash = "3de9c383a45304873803361e5486c355348c996414be5190f60d2fb8872467ff"
		score = 75
		quality = 80
		tags = "CHARMINGCYPRESS, FILE, FILE"
		os = "darwin,linux"
		os_arch = "all"
		scan_context = "file"
		rule_id = 9791
		version = 3

	strings:
		$s_1 = "/bin/bash -c while sleep 0;do { url=$(curl http"
		$s_2 = "-d \"Id="
		$s_3 = "-k $url/DMPR);"
		$s_4 = "\"$resp\" == *\"base64 -d\"* || \"$resp\" == *\"Session\"*"
		$url_pattern = "/diablo/dom.txt"

	condition:
		filesize < 100KB and ( 2 of ( $s_* ) or $url_pattern )
}

rule VOLEXITY_Apt_Malware_Macos_Vpnclient_Cc_Oct23 : CHARMINGCYPRESS FILE MEMORY
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-02-13 CharmingCypress/rules.yar#L246-L272"
		license = "BSD-2-Clause"
		description = "Detection for fake macOS VPN client used by CharmingCypress."
		author = "threatintel@volexity.com"
		id = "e0957936-dc6e-5de6-bb23-d0ef61655029"
		date = "2023-10-17"
		modified = "2023-10-27"
		reference = "TIB-20231027"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-02-13 CharmingCypress/rules.yar#L246-L272"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "11f0e38d9cf6e78f32fb2d3376badd47189b5c4456937cf382b8a574dc0d262d"
		hash = "31ca565dcbf77fec474b6dea07101f4dd6e70c1f58398eff65e2decab53a6f33"
		logic_hash = "da5e9be752648b072a9aaeed884b8e1729a14841e33ed6633a0aaae1f11bd139"
		score = 75
		quality = 80
		tags = "CHARMINGCYPRESS, FILE, MEMORY"
		os = "darwin,linux"
		os_arch = "all"
		scan_context = "file,memory"
		rule_id = 9770
		version = 3

	strings:
		$s1 = "networksetup -setsocksfirewallproxystate wi-fi off" ascii
		$s2 = "networksetup -setsocksfirewallproxy wi-fi ___serverAdd___ ___portNum___; networksetup -setsocksfirewallproxystate wi-fi on" ascii
		$s3 = "New file imported successfully." ascii
		$s4 = "Error in importing the File." ascii

	condition:
		2 of ( $s* )
}

rule VOLEXITY_Apt_Mac_Iconic : UTA0040
{
	meta:
		class = "signature"
		severity = "HIGH"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2023/2023-03-30 3CX/indicators/rules.yar#L32-L50"
		license = "BSD-2-Clause"
		description = "Detects the MACOS version of the ICONIC loader."
		author = "threatintel@volexity.com"
		id = "6d702ed3-e5b9-5324-a06b-507c9231cc00"
		date = "2023-03-30"
		modified = "2023-03-30"
		reference = "https://www.reddit.com/r/crowdstrike/comments/125r3uu/20230329_situational_awareness_crowdstrike/"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2023/2023-03-30 3CX/indicators/rules.yar#L32-L50"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "a64fa9f1c76457ecc58402142a8728ce34ccba378c17318b3340083eeb7acc67"
		logic_hash = "7b689c3931632b01869ac2f21a1edca0a5ca9007299fe7cd16962d6866c27558"
		score = 75
		quality = 80
		tags = "UTA0040"
		memory_suitable = 1

	strings:
		$str1 = "3CX Desktop App" xor(0x01-0xff)
		$str2 = "__tutma=" xor(0x01-0xff)
		$str3 = "Mozilla/5.0" xor(0x01-0xff)

	condition:
		all of them
}

rule VOLEXITY_Apt_Malware_Macos_Lightspy_Orchestrator_Decoded : BRAZENBAMBOO FILE
{
	meta:
		class = "behavior"
		severity = "MEDIUM"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L65-L112"
		license = "BSD-2-Clause"
		description = "Detects the decoded LIGHTSPY orchestrator used for macOS samples. This is the core component of the malware that loads and executes the malicious plugins."
		author = "threatintel@volexity.com"
		id = "796c02a9-a214-5e1b-9b74-08de8eae9e61"
		date = "2024-02-20"
		modified = "2024-07-03"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-11-15 BrazenBamboo/rules.yar#L65-L112"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "0f66a4daba647486d2c9d838592cba298df2dbf38f2008b6571af8a562bc306c"
		logic_hash = "f09b16cb484679699b1c2a8e12e3b2fe245a6af5a73d226983e7536dde38ca95"
		score = 75
		quality = 55
		tags = "BRAZENBAMBOO, FILE, FILE"
		os = "darwin"
		os_arch = "all"
		scan_context = "file"
		rule_id = 10253
		version = 2

	strings:
		$s1 = "start:ipaddr:port:param:" fullword
		$s2 = "sendLogWithCmd:" fullword
		$s3 = "Destroyexe" fullword
		$s4 = "DealExeCommand" fullword
		$s5 = "uploadPluginVersion" fullword
		$s6 = "DealCommandPlan" fullword
		$s7 = "getMobileInfoJsonData" fullword
		$s8 = "updateDormantConfig" fullword
		$s9 = "lightPermission" fullword
		$s10 = "wss://%@:%@/android_ws/%@/%@/S10|%@"
		$s11 = "lightCmd:" fullword
		$s12 = "DownPluginTask" fullword
		$s13 = "LoadALLPlugin" fullword
		$s14 = "getUpdateSuccessPlugin" fullword
		$s15 = "{\"cmd\":%d,\"data\":%@}"
		$s16 = "wss://%@:%@/android_ws/%@/%@/S10|%@"
		$typo = "forceUpdatePligin"
		$dev1 = "/Users/air/work/"
		$dev2 = "F_Warehouse/mac/frame/framework/framework/"
		$dev3 = "com.myapp.udid.light" fullword

	condition:
		(uint32(0) == 0xfeedface or uint32(0) == 0xfeedfacf or uint32(0) == 0xcefaedfe or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabf or uint32(0) == 0xbfbafeca) and (
uint32( 0 ) == 0xfeedfacf and ( 1 of ( $typo* ) or 1 of ( $dev* ) or 4 of ( $s* ) )
		)
}

rule VOLEXITY_Apt_Malware_Any_Macma_A : STORMBAMBOO FILE MEMORY
{
	meta:
		class = "behavior"
		severity = "MEDIUM"
		source = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L63-L111"
		license = "BSD-2-Clause"
		description = "Detects variants of the MACMA backdoor, variants of MACMA have been discovered for macOS and android."
		author = "threatintel@volexity.com"
		id = "6ab45af1-41e5-53fc-9297-e2bc07ebf797"
		date = "2021-11-12"
		modified = "2024-08-02"
		reference = "https://blog.google/threat-analysis-group/analyzing-watering-hole-campaign-using-macos-exploits/"
		source_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/2024/2024-08-02 StormBamboo/rules.yar#L63-L111"
		license_url = "https://github.com/volexity/threat-intel/blob/683296427d8c7f08938ce6c587f618c938cf4c54/LICENSE.txt"
		hash = "cf5edcff4053e29cb236d3ed1fe06ca93ae6f64f26e25117d68ee130b9bc60c8"
		hash = "9b71fad3280cf36501fe110e022845b29c1fb1343d5250769eada7c36bc45f70"
		hash = "623f99cbe20af8b79cbfea7f485d47d3462d927153d24cac4745d7043c15619a"
		hash = "d599d7814adbab0f1442f5a10074e00f3a776ce183ea924abcd6154f0d068bb4"
		logic_hash = "7ebaff9fddf6491d6b1ed9ab14c1b87dc8df850536e55aa723d625a593b33ed7"
		score = 75
		quality = 53
		tags = "STORMBAMBOO, FILE, MEMORY"
		os = "all"
		os_arch = "all"
		report1 = "TIB-20231221"
		report2 = "TIB-20240227"
		scan_context = "file,memory"
		rule_id = 6114
		version = 9

	strings:
		$magic1 = "curl -o %s http://cgi1.apnic.net/cgi-bin/my-ip.php" fullword ascii
		$magic2 = "[FST%d]: WhyUserCancel UNKNOW: %d" fullword ascii
		$magic3 = "[FST%d]: wait C2 prepare ready TIMEOUT, fd: %d" fullword ascii
		$magic4 = "[FST%d]: wait C2 ack file content TIMEOUT, fd: %d" fullword ascii
		$magic5 = "[FST%d]: TIMER_CHECK_CANCEL WhyUserCancel UNKNOW: %d" fullword ascii
		$magic6 = "[FST%d]: encrypt file info key=%s, crc v1=0x%p, v2=0x%p" fullword ascii
		$s1 = "auto bbbbbaaend:%d path %s" fullword ascii
		$s2 = "0keyboardRecirderStopv" fullword ascii
		$s3 = "curl begin..." fullword ascii
		$s4 = "curl over!" fullword ascii
		$s5 = "kAgent fail" fullword ascii
		$s6 = "put !!!!" fullword ascii
		$s7 = "vret!!!!!! %d" fullword ascii
		$s8 = "save Setting Success" fullword ascii
		$s9 = "Start Filesyste Search." fullword ascii
		$s10 = "./SearchFileTool" fullword ascii
		$s11 = "put unknow exception in MonitorQueue" fullword ascii
		$s12 = "./netcfg2.ini" fullword ascii
		$s13 = ".killchecker_" fullword ascii
		$s14 = "./param.ini" fullword ascii

	condition:
		any of ( $magic* ) or 7 of ( $s* )
}
