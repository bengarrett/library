package fat_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bengarrett/library/disk/fat"
	"github.com/nalgeon/be"
)

func setFAT12(tbl []byte, cluster, val uint16) {
	off := int(cluster + cluster/2)
	if cluster&1 != 0 {
		tbl[off] = (tbl[off] & 0x0F) | byte((val&0x0F)<<4)
		tbl[off+1] = byte((val >> 4) & 0xFF)
	} else {
		tbl[off] = byte(val & 0xFF)
		tbl[off+1] = (tbl[off+1] & 0xF0) | byte((val>>8)&0x0F)
	}
}

func buildFAT12Image() []byte {
	// 32 sectors * 512 bytes = 16 KiB FAT12 image:
	// sector 0: boot sector, sector 1: FAT, sector 2: root dir (16 entries), sectors 3..31: data.
	img := make([]byte, 32*512)
	bpb := img[0:512]
	copy(bpb[3:11], "MSDOS5.0")
	binary.LittleEndian.PutUint16(bpb[11:13], 512) // bytes per sector
	bpb[13] = 1                                    // sectors per cluster
	binary.LittleEndian.PutUint16(bpb[14:16], 1)   // reserved sectors
	bpb[16] = 1                                    // number of FATs
	binary.LittleEndian.PutUint16(bpb[17:19], 16)  // root entries (1 sector)
	binary.LittleEndian.PutUint16(bpb[19:21], 32)  // total sectors
	binary.LittleEndian.PutUint16(bpb[22:24], 1)   // sectors per FAT
	copy(bpb[43:54], "TESTFLOPPY ")

	tbl := img[512:1024]
	tbl[0], tbl[1], tbl[2] = 0xF0, 0xFF, 0xFF
	// File 1 ("HELLO.TXT"): clusters 2 -> 3 -> EOF (600 bytes spanning 2 clusters).
	setFAT12(tbl, 2, 3)
	setFAT12(tbl, 3, 0xFFF)
	// Subdir ("SUB"): cluster 4 -> EOF.
	setFAT12(tbl, 4, 0xFFF)
	// File 2 ("SUB/NESTED.TXT"): cluster 5 -> EOF.
	setFAT12(tbl, 5, 0xFFF)

	root := img[1024:1536]
	// Entry 0: HELLO.TXT (600 bytes, cluster 2).
	copy(root[0:11], "HELLO   TXT")
	root[11] = 0x20
	root[13] = 150                                               // 1.5s creation tenths
	binary.LittleEndian.PutUint16(root[14:16], (10<<11)|5<<5)    // 10:05:00
	binary.LittleEndian.PutUint16(root[16:18], (15<<9)|(3<<5)|4) // 1995-03-04
	binary.LittleEndian.PutUint16(root[18:20], (16<<9)|(6<<5)|7) // 1996-06-07
	binary.LittleEndian.PutUint16(root[24:26], (46<<9)|(12<<5)|15)
	binary.LittleEndian.PutUint16(root[26:28], 2)
	binary.LittleEndian.PutUint32(root[28:32], 600)

	// Entry 1: SUB directory (cluster 4).
	copy(root[32:43], "SUB        ")
	root[32+11] = 0x10
	binary.LittleEndian.PutUint16(root[32+26:32+28], 4)

	// Data area starts at sector 3 (offset 1536).
	// Cluster 2 (offset 1536) and Cluster 3 (offset 2048): 600 bytes of 'A' + 'B'.
	copy(img[1536:2048], bytes.Repeat([]byte{'A'}, 512))
	copy(img[2048:2048+88], bytes.Repeat([]byte{'B'}, 88))

	// Cluster 4 (offset 2560): SUB directory containing NESTED.TXT (cluster 5).
	sub := img[2560:3072]
	copy(sub[0:11], "NESTED  TXT")
	sub[11] = 0x20
	binary.LittleEndian.PutUint16(sub[26:28], 5)
	binary.LittleEndian.PutUint32(sub[28:32], 11)

	// Cluster 5 (offset 3072): "nested data".
	copy(img[3072:], "nested data")

	return img
}

func TestReadFAT12(t *testing.T) {
	t.Parallel()

	img := buildFAT12Image()
	r, err := fat.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	be.Equal(t, r.Type, fat.FAT12)
	be.Equal(t, r.Volume, "TESTFLOPPY")
	be.Equal(t, r.OEM, "MSDOS5.0")
	be.Equal(t, len(r.File), 2)

	be.Equal(t, r.File[0].Name, "HELLO.TXT")
	be.Equal(t, r.File[0].Created, time.Date(1995, time.March, 4, 10, 5, 1, 500_000_000, time.UTC))
	be.Equal(t, r.File[0].Accessed, time.Date(1996, time.June, 7, 0, 0, 0, 0, time.UTC))
	rc, err := r.File[0].Open()
	be.Err(t, err, nil)
	got, err := io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Err(t, rc.Close(), nil)
	want := append(bytes.Repeat([]byte{'A'}, 512), bytes.Repeat([]byte{'B'}, 88)...)
	be.Equal(t, bytes.Equal(got, want), true)

	be.Equal(t, r.File[1].Name, "SUB/NESTED.TXT")
	rc, err = r.File[1].Open()
	be.Err(t, err, nil)
	got, err = io.ReadAll(rc)
	be.Err(t, err, nil)
	be.Err(t, rc.Close(), nil)
	be.Equal(t, string(got), "nested data")
}

func TestExtract(t *testing.T) {
	t.Parallel()

	img := buildFAT12Image()
	dst := t.TempDir()
	r, err := fat.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	err = r.ExtractAll(dst)
	be.Err(t, err, nil)

	got, err := os.ReadFile(filepath.Join(dst, "SUB", "NESTED.TXT"))
	be.Err(t, err, nil)
	be.Equal(t, string(got), "nested data")
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("too small", func(t *testing.T) {
		t.Parallel()
		_, err := fat.NewReader(bytes.NewReader([]byte("tiny")), 4)
		be.Equal(t, errors.Is(err, fat.ErrFormat), true)
	})

	t.Run("zeroed boot sector", func(t *testing.T) {
		t.Parallel()
		b := make([]byte, 4096)
		_, err := fat.NewReader(bytes.NewReader(b), int64(len(b)))
		be.Equal(t, errors.Is(err, fat.ErrFormat), true)
	})

	t.Run("truncated chain", func(t *testing.T) {
		t.Parallel()
		img := buildFAT12Image()
		// Truncate HELLO.TXT chain from 2 clusters (600B) to 1 cluster (512B).
		setFAT12(img[512:1024], 2, 0xFFF)
		r, err := fat.NewReader(bytes.NewReader(img), int64(len(img)))
		be.Err(t, err, nil)
		_, err = r.File[0].Open()
		be.Equal(t, errors.Is(err, fat.ErrCorrupt), true)
	})
}

func TestLFNAndVolumeLabel(t *testing.T) {
	t.Parallel()

	img := buildFAT12Image()
	root := img[1024:1536]

	// Entry 2: root volume label ("DOSDISK").
	copy(root[64:75], "DOSDISK    ")
	root[64+11] = 0x08

	// Entry 3: deleted entry (should be skipped).
	root[96] = 0xE5

	// Entry 4 (LFN) + Entry 5 (8.3 "LONGNA~1TXT") -> "LongName.txt".
	shortName := []byte("LONGNA~1TXT")
	var sum byte
	for _, b := range shortName {
		sum = ((sum & 1) << 7) + (sum >> 1) + b
	}
	lfn := root[128:160]
	lfn[0] = 0x41
	lfn[11] = 0x0F
	lfn[13] = sum
	nameRunes := []uint16{'L', 'o', 'n', 'g', 'N', 'a', 'm', 'e', '.', 't', 'x', 't', 0}
	for i := range 5 {
		binary.LittleEndian.PutUint16(lfn[1+i*2:3+i*2], nameRunes[i])
	}
	for i := range 6 {
		binary.LittleEndian.PutUint16(lfn[14+i*2:16+i*2], nameRunes[5+i])
	}
	for i := range 2 {
		binary.LittleEndian.PutUint16(lfn[28+i*2:30+i*2], nameRunes[11+i])
	}

	ent := root[160:192]
	copy(ent[0:11], shortName)
	ent[11] = 0x20
	binary.LittleEndian.PutUint16(ent[26:28], 5)
	binary.LittleEndian.PutUint32(ent[28:32], 11)

	r, err := fat.NewReader(bytes.NewReader(img), int64(len(img)))
	be.Err(t, err, nil)
	be.Equal(t, r.Volume, "DOSDISK")
	be.Equal(t, len(r.File), 3)
	be.Equal(t, r.File[2].Name, "LongName.txt")
}
