rule TestRule
{
    meta:
        description = "Regla de prueba para cualquier EXE"
        family = "Test"
        severity = "Baja"
    strings:
        $mz = "MZ"   // todos los ejecutables de Windows comienzan con MZ
    condition:
        $mz
}
