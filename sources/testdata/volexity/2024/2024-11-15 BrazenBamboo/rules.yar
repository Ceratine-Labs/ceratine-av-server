rule apt_malware_win_deepdata_module: BrazenBamboo
{
    meta:
        author = "threatintel@volexity.com"
        description = "Detects modules used by DEEPDATA based on the required export names used by those modules."
        date = "2024-07-30"
        hash1 = "c782346bf9e5c08a0c43a85d4991f26b0b3c99c054fa83beb4a9e406906f011e"
        os = "win"
        os_arch = "all"
        scan_context = "file,memory"
        severity = "critical"
        last_modified = "2024-11-14T11:42:20Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
        rule_id = 10868
        version = 2

    strings:
        $str1 = "ExecuteCommand"
        $str2 = "GetPluginCommandID"
        $str3 = "GetPluginName"
        $str4 = "GetPluginVersion"

    condition:
        all of them
}
rule apt_malware_macos_lightspy_orchestrator_decoded_log_strings : BrazenBamboo
{
    meta:
        author = "threatintel@volexity.com"
        description = "Detects the decoded LIGHTSPY orchestrator used for macOS samples. This is the core component of the malware that loads and executes the malicious plugins. This rule focuses on the unique log strings present in the binary."
        date = "2024-02-20"
        hash1 = "0f66a4daba647486d2c9d838592cba298df2dbf38f2008b6571af8a562bc306c"
        os = "darwin"
        os_arch = "all"
        scan_context = "file"
        severity = "critical"
        last_modified = "2024-07-03T13:28:27Z"
        license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"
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

