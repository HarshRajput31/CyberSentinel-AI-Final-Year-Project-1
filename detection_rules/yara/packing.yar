import "math"

rule high_entropy_content
{
    meta:
        severity = "medium"
        description = "Overall file entropy suggests packing, compression or encryption"
    condition:
        filesize > 512 and math.entropy(0, filesize) >= 7.2
}
