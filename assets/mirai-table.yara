// Mirai family: the string table obfuscated with the effective XOR byte 0x22
// (table_key 0xDEADBEEF applied as k1^k2^k3^k4 per byte). Structural signature,
// derived from public facts about the family; no code copied.
rule Mirai_StringTable_Xor22
{
    meta:
        description = "Mirai bot string table, XOR 0x22 (table_key 0xDEADBEEF)"
        reference = "https://github.com/jgamblin/Mirai-Source-Code"
        license = "derived facts (no code copied)"
    strings:
        $table_key = { EF BE AD DE }   // table_key = 0xDEADBEEF, little endian
        $cnc        = { 41 4C 41 0C 41 4A 43 4C 45 47 4F 47 0C 41 4D 4F 22 }   // "cnc.changeme.com"
        $report     = { 50 47 52 4D 50 56 0C 41 4A 43 4C 45 47 4F 47 0C 41 4D 4F 22 }   // "report.changeme.com"
        $busybox_ps = { 0D 40 4B 4C 0D 40 57 51 5B 40 4D 5A 02 52 51 22 }   // "/bin/busybox ps"
    condition:
        $table_key or 2 of them
}
