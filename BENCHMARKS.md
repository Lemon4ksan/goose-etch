# Benchmarks and SLOC / BCE Summary

Measured on `goose-etch` via `goose-lit profile benches/etch_bench.goose` (`-O2`, Windows x86_64 with `tools/gcc_noavx.cmd`, TSC ~2.50 GHz, `rdtscp` overhead 29 cycles).

## Throughput Suite (`benches/etch_bench.goose`)

Every benchmark reports `0` heap allocations per operation (`allocs/op = 0`).

| Benchmark | Iters | ns/op | cyc/op | MB/s | net B/op | scr B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Detect_Formats` (17 fixtures; `ContainerKind` has 18 formats + `Unknown`) | 31608 | 627.4 | 1566.0 | 867.0 | 0 | 0 | 0 |
| `Read_ID3v2_Compound` | 4070 | 5007.2 | 12497.5 | 203.3 | 24578 | 49156 | 0 |
| `Read_FLAC_Metadata` | 12000 | 1197.7 | 2989.2 | 715.6 | 24578 | 0 | 0 |
| `Read_Ogg_Opus` | 6729 | 2816.6 | 7029.9 | 167.9 | 24578 | 0 | 0 |
| `Read_MP4_Moov` | 26359 | 554.9 | 1385.0 | 735.2 | 24578 | 0 | 0 |
| `Read_WebM_EBML` | 14126 | 1167.4 | 2913.8 | 201.3 | 24578 | 0 | 0 |
| `Read_WAV_RIFF` | 114172 | 152.1 | 379.6 | 828.4 | 24578 | 0 | 0 |
| `Read_AIFF_ID3` | 113955 | 191.9 | 479.0 | 521.0 | 24578 | 0 | 0 |
| `Read_ASF_WMA` | 35472 | 469.6 | 1172.0 | 924.2 | 24578 | 0 | 0 |
| `Read_APEv2` | 12691 | 1116.7 | 2787.1 | 300.0 | 24578 | 0 | 0 |
| `Read_JPEG_EXIF_XMP` | 12000 | 1528.8 | 3815.8 | 160.3 | 24578 | 0 | 0 |
| `Read_PNG_Chunks` | 18025 | 950.4 | 2372.1 | 297.8 | 24578 | 0 | 0 |
| `Read_HEIF_EXIF` | 12000 | 1208.2 | 3015.5 | 274.0 | 24578 | 0 | 0 |
| `Read_GIF_Comment` | 130970 | 119.5 | 298.3 | 225.9 | 24578 | 0 | 0 |
| `Write_ID3v2` | 6852 | 3347.7 | 8355.4 | 210.6 | 8194 | 32772 | 0 |
| `Write_FLAC_InPlace` | 21943 | 754.5 | 1883.2 | 1135.8 | 8194 | 0 | 0 |
| `Write_Ogg_Opus` | 5875 | 2661.4 | 6642.5 | 177.7 | 8194 | 0 | 0 |
| `Write_MP4_ShiftOffsets` | 13974 | 1247.9 | 3114.5 | 327.0 | 8194 | 0 | 0 |
| `Write_AIFF_ID3` | 19542 | 694.6 | 1733.5 | 144.0 | 8194 | 0 | 0 |
| `Write_ASF_WMA` | 14400 | 1370.6 | 3420.7 | 316.7 | 8194 | 0 | 0 |
| `Strip_JPEG_Privacy` | 15324 | 1235.1 | 3082.5 | 198.4 | 0 | 0 | 0 |
| `Strip_PNG_Privacy` | 10291 | 1615.9 | 4033.0 | 175.1 | 0 | 0 | 0 |
| `Strip_WebP_Privacy` | 4570 | 3174.5 | 7923.0 | 73.7 | 0 | 0 | 0 |
| `Strip_TIFF_Pixels` | 13258 | 1251.1 | 3122.6 | 230.2 | 0 | 0 | 0 |
| `Strip_HEIF_Privacy` | 7183 | 2395.0 | 5977.6 | 138.2 | 0 | 0 | 0 |
| `Strip_GIF_Privacy` | 21352 | 958.6 | 2392.4 | 28.2 | 0 | 0 | 0 |
| `Strip_SVG_Privacy` | 12000 | 1305.9 | 3259.3 | 121.8 | 0 | 0 | 0 |
| `Strip_JXL_Privacy` | 14380 | 970.9 | 2423.3 | 224.5 | 0 | 0 | 0 |
| `Strip_WebM_InPlace` | 10000 | 1462.4 | 3650.0 | 160.7 | 0 | 0 | 0 |
| `ProbeSession_MP4_Range` | 32822 | 544.5 | 1359.1 | 749.2 | 24578 | 0 | 0 |
| `Core_CP1251_Base64` | 67854 | 233.7 | 583.4 | 273.8 | 0 | 0 | 0 |
| `Core_TagBag_Roundtrip` | 29136 | 616.0 | 1537.6 | 415.6 | 0 | 0 | 0 |

## Code Size, Smells, and BCE (`goose-lit sloc`)

Measured with `goose-lit sloc . --smells --bce` and ratcheted in `.lit/sloc-baseline`:

- **Total**: `Files: 20 | SLOC: 18004 | Stmts: 14628 | Pack: 0.81 | Comments: 748 | Smells: 0 | Verdict: UNCHANGED`
- **Ratchet delta vs `.lit/sloc-baseline`**: `SLOC 0 | Stmts 0 | Tokens 0 | Comments 0 | Smells 0 | BCE_kept 0`

| Directory | Files | SLOC | Stmts | Pack | Smells |
| --- | ---: | ---: | ---: | ---: | ---: |
| `.` (`etch.goose`) | 1 | 21 | 21 | 1.00 | 0 |
| `api` | 1 | 904 | 781 | 0.86 | 0 |
| `asf` | 1 | 1041 | 808 | 0.78 | 0 |
| `core` | 4 | 2220 | 1702 | 0.77 | 0 |
| `ebml` | 1 | 1621 | 1438 | 0.89 | 0 |
| `flac` | 1 | 1230 | 930 | 0.76 | 0 |
| `id3` | 3 | 2668 | 2076 | 0.78 | 0 |
| `image` | 4 | 3206 | 2836 | 0.88 | 0 |
| `mp4` | 1 | 2570 | 2132 | 0.83 | 0 |
| `ogg` | 1 | 1278 | 950 | 0.74 | 0 |
| `riff` | 2 | 1245 | 954 | 0.77 | 0 |
