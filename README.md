# Library

Library is a large collection of decompression and extraction packages for legacy file archive formats and disk images. These formats were once common on obsolete computers and micros, used on PC, MS-DOS, CP/M, Unix, Commodore Amiga, and Atari ST. Library is for Go with no dependencies; the packages are performant, uniform, and unencumbered by some quirky design choices found in bygone C libraries and tools.

Library is for reading, decompression, and file extraction only. The packages are idiomatic Go, safe, and handle niceties like metadata and other embedded data. And where possible, it has been tested on 100,000+ real-world files collected from numerous CD, DVD, FTP, and BBS file collections. But obviously, not all formats are equal, and there are far fewer real-world examples of DWC archives than ZIP files.

To be upfront, the packages were prompted, and fairly, that may mean they are not suitable for everyone on legal or moral grounds. Nevertheless, many of these formats are not only abandoned, but their sources and specifications are copyright-free and have been in the public domain for decades. Where possible, the original authors and references are credited and linked in the package headers.

As for the code itself, it was prompted into a working state and repeatedly tested against samples created with the original tools using different archive versions and compression methods. The code was heavily refactored by hand numerous times and cleaned up. I don't believe in delivering low-effort code, regardless of how it was created, well except for maybe unit tests. 😏

I created the Library package because I needed a reliable way to handle these old formats running Go in server environments. Using [os/exec](https://pkg.go.dev/os/exec) with Linux tools is fine for occasional file handling; however, error handling and parsing output can be problematic. Tools and libraries on desktop distributions can also be out of sync with the same older tools running on servers. Some of the Linux tool quirks I've run into involve the arj tool refusing to handle files without the .arj extension. ZIP extractions not copying date metadata or handling recursive directories. And the Unix port of DOS arc running in an endless background loop on a server, waiting for stdin from a user keyboard that doesn't exist. Which, honestly became the trigger for the creation of the Library package.

## Library packages

| Package                                  | Category   | Extension      | Description                                                                                                                              |
| ---------------------------------------- | ---------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| [arc](arc/arc.go)                        | Archive    | `.ARC`         | [ARC](<https://fileformats.archiveteam.org/wiki/ARC_(compression_format)>) archives by SEA: Stored, Packed, Squeezed, Crunched, Squashed |
| [arj](arj/arj.go)                        | Archive    | `.ARJ`         | [ARJ](https://fileformats.archiveteam.org/wiki/ARJ) archives: Stored, Most, More, Fast, Fastest                                          |
| [dwc](dwc/dwc.go)                        | Archive    | `.DWC`         | [DWC](https://fileformats.archiveteam.org/wiki/DWC) archives using Shrunk and Stored                                                     |
| [lbr](lbr/lbr.go)                        | Archive    | `.LBR`         | [Library Utility](https://fileformats.archiveteam.org/wiki/LBR) archives                                                                 |
| [lha](lha/lha.go)                        | Archive    | `.LHA`, `.lzh` | [LHA/LZH](https://fileformats.archiveteam.org/wiki/LHA) archives packaged using LHarc, LH, LHa, and LHA                                  |
| [lzx](lzx/lzx.go)                        | Archive    | `.lzx`         | [LZX](https://fileformats.archiveteam.org/wiki/LZX) archives: Stored and compressed                                                      |
| [pak](pak/pak.go)                        | Archive    | `.PAK`         | [PAK](<https://fileformats.archiveteam.org/wiki/PAK_(ARC_extension)>) archives by NoGate using ARC, Crushed, and Distilled               |
| [zoo](zoo/zoo.go)                        | Archive    | `.ZOO`         | [ZOO](https://fileformats.archiveteam.org/wiki/ZOO) archives: Stored, LZW, and LZH                                                       |
| [compressz](compressz/compressz.go)      | Compressed | `.Z`           | [Unix compress](<https://fileformats.archiveteam.org/wiki/Compress_(Unix)>) files                                                        |
| [crunch](crunch/crunch.go)               | Compressed | `.?Z?`         | [Crunch](https://fileformats.archiveteam.org/wiki/Crunch) files                                                                          |
| [dcl](dcl/dcl.go)                        | Compressed |                | [Data Compression Library](https://fileformats.archiveteam.org/wiki/PKWARE_DCL_Implode) by PKWARE                                        |
| [squeeze](squeeze/squeeze.go)            | Compressed | `.?Q?`         | [Squeeze](https://fileformats.archiveteam.org/wiki/Squeeze) files                                                                        |
| [szdd](szdd/szdd.go)                     | Compressed | `.??_`         | [SZDD](https://fileformats.archiveteam.org/wiki/MS-DOS_installation_compression) files made with `COMPRESS.EXE` for MS-DOS 5+            |
| [pklite](pklite/pklite.go)               | Compressed | `.COM`, `.EXE` | [PKLITE](https://fileformats.archiveteam.org/wiki/PKLITE) by PKWARE compressed DOS executables                                           |
| [scrunch](scrunch/scrunch.go)            | Compressed | `.COM`         | [SCRNCH](https://fileformats.archiveteam.org/wiki/SCRNCH) by Graeme W. McRae Run-Mode `.COM` compressed DOS executables                  |
| [shrinker](shrinker/shrinker.go)         | Compressed | `.EXE`         | [Shrinker](https://fileformats.archiveteam.org/wiki/Shrinker) v3.2-3.3 by Blink Inc. compressed Win32 PE executables                    |
| [upx](upx/upx.go)                        | Compressed | `.COM`, `.SYS`, `.EXE`, `.DLL`, ELF | [UPX](https://fileformats.archiveteam.org/wiki/UPX) compressed DOS executables, Win32 PE binaries, and Intel Linux ELF binaries (NRV2B/2D/2E, LZMA) |
| [thedraw](thedraw/thedraw.go)            | Compressed | `.COM`         | [TheDraw](https://fileformats.archiveteam.org/wiki/TheDraw_COM) self-displaying DOS ANSI screen saves                                    |
| [xpk](xpk/xpk.go)                        | Compressed |                | Amiga [XPK](https://fileformats.archiveteam.org/wiki/XPK) containers: GZIP, BZP2, NUKE, and NONE                                         |
| [zip/unshrink](zip/unshrink/unshrink.go) | Register   | `.ZIP`         | Unshrink [ZIP](https://fileformats.archiveteam.org/wiki/ZIP) files using the Shrink method                                               |
| [zip/expand](zip/expand/expand.go)       | Register   | `.ZIP`         | Expand [ZIP](https://fileformats.archiveteam.org/wiki/ZIP) files using the Reduce method                                                 |
| [zip/explode](zip/explode/explode.go)    | Register   | `.ZIP`         | Explode [ZIP](https://fileformats.archiveteam.org/wiki/ZIP) files using the Implode method                                               |
| [zip/dcl](zip/dcl/dcl.go)                | Register   | `.ZIP`         | Decompress [ZIP](https://fileformats.archiveteam.org/wiki/ZIP) files using Method 10 (PKWARE DCL Implode)                                |
| [zip/zipcrypto](zip/zipcrypto/zipcrypto.go) | Helper  | `.ZIP`         | Decrypt traditional PKWARE ZipCrypto entries exposed via `archive/zip.File.OpenRaw`                                                      |
| [disk/adf](disk/adf/adf.go)              | Disk       | `.adf`         | [Amiga Disk File](<https://fileformats.archiveteam.org/wiki/ADF_(Amiga)>) OFS and FFS floppy disk image                                  |
| [disk/cp2](disk/cp2/cp2.go)              | Disk       | `.CP2`         | [SNATCH-IT](https://fileformats.archiveteam.org/wiki/CP2) floppy disk image dumps of Copy II-PC transfers                                |
| [disk/dms](disk/dms/dms.go)              | Disk       | `.dms`         | [Disk Masher System](https://fileformats.archiveteam.org/wiki/DMS) by SDS Software floppy disk image                                     |
| [disk/fat](disk/fat/fat.go)              | Disk       | `.IMG`, `.IMA` | [FAT](https://fileformats.archiveteam.org/wiki/FAT) disk images using FAT12, FAT16, and FAT32                                            |
| [disk/imd](disk/imd/imd.go)              | Disk       | `.IMD`         | [ImageDisk](https://fileformats.archiveteam.org/wiki/ImageDisk) by Dave Dunfield floppy disk image                                       |
| [disk/td0](disk/td0/td0.go)              | Disk       | `.TD0`         | [TeleDisk](https://fileformats.archiveteam.org/wiki/TD0) by Sydex floppy disk image                                                      |
| [disk/wrp](disk/wrp/wrp.go)              | Disk       | `.wrp`         | [Warp](https://fileformats.archiveteam.org/wiki/WRP) v1.1 by SDS Software floppy disk image                                              |
| [disk/bincue](disk/bincue/bincue.go)     | Disc       | `.bin`, `.cue` | [CUE and BIN](https://fileformats.archiveteam.org/wiki/CUE_and_BIN) raw data optical disc image                                          |
| [disk/iso9660](disk/iso9660/iso9660.go)  | Disc       | `.iso`         | [ISO 9660](https://fileformats.archiveteam.org/wiki/ISO_9660) and Joliet optical disc image                                              |

## Usage

### Reading an archive

The library archive packages follow the standard [archive/zip](https://pkg.go.dev/archive/zip) patterns, using
OpenReader, NewReader, File.Open, and ExtractAll.

```go
package main

import (
	"fmt"
	"io"
	"log"

	"github.com/bengarrett/library/arc"
)

func main() {
	r, err := arc.OpenReader("ARCHIVE.ARC")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			log.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s: %d bytes\n", f.Name, len(data))
	}
}
```

### Using the ZIP methods with archive/zip

Here is the Go standard library archive/zip Reader [example](https://pkg.go.dev/archive/zip#example-Reader),
wired to register the library/zip packages for the Shrink, Reduce, and Implode methods.
After registering, Go continues to handle standard Deflate compression as well.

```go
package main

import (
	"archive/zip" // Go's zip package and deflate handler
	"fmt"
	"io"
	"log"
	"os"

	"github.com/bengarrett/library/zip/expand"
	"github.com/bengarrett/library/zip/explode"
	"github.com/bengarrett/library/zip/unshrink"
)

func main() {
	// Register the PKZIP 1.x decompressors.
	unshrink.Register()
	expand.Register()
	explode.Register()

	// Open a zip archive for reading, using either
	// Deflate, Shrink, Reduce, or Implode methods.
	r, err := zip.OpenReader("ARCHIVE.ZIP")
	if err != nil {
		log.Fatal(err)
	}
	defer r.Close()

	// Iterate through the files in the archive,
	// printing some of their contents.
	for _, f := range r.File {
		fmt.Printf("Contents of %s:\n", f.Name)
		rc, err := f.Open()
		if err != nil {
			log.Fatal(err)
		}
		_, err = io.CopyN(os.Stdout, rc, 68)
		if err != nil {
			log.Fatal(err)
		}
		rc.Close()
		fmt.Println()
	}
}
```

### Reading files from a disc image

Use `disk/iso9660` to list files from an ISO 9660 disc image:

```go
package main

import (
	"fmt"
	"log"

	"github.com/bengarrett/library/disk/iso9660"
)

func main() {
	iso, err := iso9660.OpenReader("DISC.ISO")
	if err != nil {
		log.Fatal(err)
	}
	defer iso.Close()

	for _, f := range iso.File {
		fmt.Printf("%s: %d bytes\n", f.Name, f.Size)
	}
}
```

## Other integrations

### Third party packages

Combine or interchange these with Library to give your applications even wider archive coverage.

- 7-Zip - [bodgit/sevenzip](https://github.com/bodgit/sevenzip)
- Brotli - [andybalholm/brotli](https://github.com/andybalholm/brotli)
- CAB - [abemedia/go-cabinet](https://github.com/abemedia/go-cabinet)
- FAT, ISO 9660, and disk images - [diskfs/go-diskfs](https://github.com/diskfs/go-diskfs)
- LZMA / XZ - [ulikunitz/xz](https://github.com/ulikunitz/xz)
- ISO 9660 - [kdomanski/iso9660](https://github.com/kdomanski/iso9660)
- RAR v1.5 to RAR5 - [nwaples/rardecode](https://github.com/nwaples/rardecode)
- Zstandard, LZ4, Brotli - [klauspost/compress](https://github.com/klauspost/compress)
- A multiple format wrapper - [mholt/archives](https://github.com/mholt/archives)

### Third party non-Go packages

Reference implementations and decompression libraries used while building or documenting Library. All are written in C unless noted otherwise:

- Amiga/Atari packers including XPK sub-packers - [temisu/ancient](https://github.com/temisu/ancient) (C++17)
- Amiga DMS disk images - [timofonic-retro/xdms](https://github.com/timofonic-retro/xdms)
- Amiga XPK framework and sub-libraries - [xpk_Source.lha](https://aminet.net/package/util/pack/xpk_Source.lha) (C/68k asm)
- ARC archives - [hyc/arc](https://github.com/hyc/arc)
- ARJ archives - [Open-source ARJ](https://arj.sourceforge.net/), [tripsin/unarj](https://github.com/tripsin/unarj/)
- CP/M LBR archives - [skissane/lar](https://github.com/skissane/lar)
- Legacy ZIP Shrink, Reduce, and Implode - [jsummers/oldunzip](https://github.com/jsummers/oldunzip), [hwzip](https://www.hanshq.net/zip2.html)
- LHA, LZH, and LArc archives - [fragglet/lhasa](https://fragglet.github.io/lhasa/)
- PAK and retro Amiga/PC archives - [MacPaw/XADMaster](https://github.com/MacPaw/XADMaster/) (C/Obj-C)
- PKLITE, Unix compress, DWC, and SZDD - [jsummers/deark](https://github.com/jsummers/deark)
- PKWARE DCL Implode - [madler/zlib contrib/blast](https://github.com/madler/zlib/tree/master/contrib/blast)
- SZDD and KWAJ - [libmspack](https://www.cabextract.org.uk/libmspack/doc/szdd_kwaj_format.html)
- Unix `.Z` compress - [vapier/ncompress](https://github.com/vapier/ncompress)
- ZOO archives - [jduerstock/zoo](https://github.com/jduerstock/zoo)

### Potential formats

#### PC and Microsoft DOS

- ACE - WinACE and ACE 1.0 and 2.0 archives by Marcel Lemke.
- [AIN](https://fileformats.archiveteam.org/wiki/AIN) - DOS archiver by Transas Marine, 1993-1995.
- HA - Open-source archiver by Harri Hirvola, 1993.
- HYP - Hyper DOS archiver by Peter Sawatzki and Klaus Nischke, 1989-1992.
- MD - MDCD DOS archiver by Mike Davenport, 1988-1990.
- Q - Quantum archiver by David Stafford and Cinematronics, 1994.
- [SQZ](https://fileformats.archiveteam.org/wiki/Squeeze_It) - Squeeze It MS-DOS archiver by Jonas Hammarberg, 1992-1993.
- [UC2](https://fileformats.archiveteam.org/wiki/UC2) - UltraCompressor II DOS and OS/2 archiver by AIP-NL, 1994.

#### DOS executable packers

- [AINEXE](https://fileformats.archiveteam.org/wiki/AINEXE#AINEXE) - Packer bundled with AIN by Transas Marine, 1993-1995.
- [AXE](<https://fileformats.archiveteam.org/wiki/AXE_(executable_compression)>) - Packer by SEA of ARC fame, 1988
- [COMPACK](https://fileformats.archiveteam.org/wiki/COMPACK) - Early packer, 1989-1990.
- [DIET](<https://fileformats.archiveteam.org/wiki/DIET_(compression)>) - Executable and data file packer by Teddy Matsumoto, 1991-1992.
- [EXEPACK](https://fileformats.archiveteam.org/wiki/EXEPACK) - Packer shipped with MASM and LINK by Microsoft, 1985-1990.
- [LZEXE](https://fileformats.archiveteam.org/wiki/LZEXE) - Packer by Fabrice Bellard, 1989-1990.
- [TinyProg](https://fileformats.archiveteam.org/wiki/TINYPROG) - Compact packer by Thomas Pytel, 1991-1994.
- [WWPack](https://fileformats.archiveteam.org/wiki/WWPACK) - High-ratio packer by Piotr Warezak and Rafal Wierzbicki, 1994-1997.

#### DOS installers

- [InstallShield](https://fileformats.archiveteam.org/wiki/InstallShield_Z) - Early Z and later CAB installer archives by InstallShield Software, 1990s.
- [KWAJ](https://fileformats.archiveteam.org/wiki/Microsoft_KWAJ_installation_compression) - Microsoft COMPRESS.EXE and EXPAND.EXE installer compression, 1993-1997.
- [Wise](https://fileformats.archiveteam.org/wiki/Wise_installer_package) - Self-extracting installer archives by Wise Solutions, 1990s-2000s.

#### Amiga and Mac

- BIN - MacBinary Classic Mac file wrapper.
- CPT - Compact Pro Classic Mac archives.
- DD - DiskDoubler Classic Mac archives.
- HQX - BinHex Classic Mac encoded archives.
- PP - PowerPacker Amiga executable and data packer.
- SIT - StuffIt and SITX Classic Mac archives.

#### Disk images

- ATR - Atari 8-bit floppy disk images.
- D64 - Commodore 64 floppy disk images.
- MSA - Atari ST Magic Shadow Archiver floppy disk images.
- SDK - Apple II ShrinkIt disk images.
- SHK - Apple II ShrinkIt file archives.
- ST - Atari ST raw floppy disk images.
- T64 - Commodore 64 tape archive images.

#### Enhancements to existing packages

- SFX - Self-extracting support for ARJ, LHA, and ARC by scanning past the leading executable stub.
- XPK - Additional sub-packers not yet supported (reference source in [temisu/ancient](https://github.com/temisu/ancient) and Aminet's [xpk_Source.lha](https://aminet.net/package/util/pack/xpk_Source.lha)):
  - **BLZW** (by Bryan Ford) — Classic LZW compression, similar to Unix `compress`. **Easy** — small standalone decoder, very close to `library/compressz`.
  - **RAKE** (by Karsten Dageförde) — LZ77 variant built for fast decompression, using static Huffman coding for lengths and three-step offset coding. **Medium** — clean algorithm, mostly careful bit-layout matching.
  - **MASH** (by Zdenek Kabelac) — LZRW-based packer with Huffman-coded offsets/lengths, popular for general data and backups. **Medium** — roughly similar size to `lha`'s static decoder.
  - **SQSH** (by John Hendrikx) — Specialized packer tuned for 8-bit Amiga audio samples and tracker modules (delta-encoded DPCM + adaptive coding). **Medium** — straightforward once the sample-delta rules are handled.
  - **SHRI** (by Matthias Meixner) — Older Huffman + LZ packer found on early XPK disks. **Medium–hard** — more stateful with fewer clean reference specs than the others.
- ZIP - Spanned/multi-volume archives. Later non-Deflate methods (Deflate64, BZIP2, LZMA, Zstd, PPMd) are also unsupported by `archive/zip`.
