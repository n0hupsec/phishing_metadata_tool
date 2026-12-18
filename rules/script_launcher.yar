rule script_launcher
{
    meta:
        description = "Command strings typical of a script dropper"
    strings:
        $cmd     = "cmd.exe" nocase
        $ps      = "powershell" nocase
        $hidden  = "-w hidden" nocase
        $download = "DownloadString" nocase
        $b64     = "FromBase64String" nocase
    condition:
        any of them
}
