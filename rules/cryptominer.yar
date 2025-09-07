rule Cryptominer_Generic {
    meta:
        description = "Detecta cadenas comunes de cryptominers"
        family = "Cryptominer"
        severity = "Media"
    strings:
        $xmr = "stratum+tcp://"
        $pool = "pool.minexmr.com"
        $coin = "monero"
    condition:
        any of them
}
