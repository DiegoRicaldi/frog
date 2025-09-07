rule Ransomware_Generic {
    meta:
        description = "Detecta cadenas comunes de ransomware"
        family = "Ransomware"
        severity = "Alta"
    strings:
        $a1 = "YOUR FILES HAVE BEEN ENCRYPTED"
        $a2 = "All your documents, photos, databases and other important files"
        $a3 = "Bitcoin"
        $a4 = "Decrypt"
    condition:
        any of ($a*)
}

