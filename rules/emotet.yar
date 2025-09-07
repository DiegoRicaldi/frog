rule Emotet_Family
{
    meta:
        description = "Detecta muestras de Emotet"
        family = "Emotet"
        severity = "Alta"
    strings:
        $s1 = "emotet" ascii nocase
        $s2 = "client_id" wide
    condition:
        any of them
}
