rule office_autostart
{
    meta:
        description = "Auto-start routine inside an Office document"
    strings:
        $autoopen   = "AutoOpen" nocase
        $docopen    = "Document_Open" nocase
        $bookopen   = "Workbook_Open" nocase
        $auto_open  = "Auto_Open" nocase
    condition:
        any of them
}
