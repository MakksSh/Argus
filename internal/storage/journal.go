package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"unicode/utf8"
)

const (
	journalName   = ".storage-journal"
	scratchName   = ".storage-tmp"
	journalMagic  = "ARGUS-STORAGE\x00\x01" // includes the format version
	maxPayload    = 32 << 20                // aggregate JSON bytes in a transaction; also max file size for Read
	entryHeader   = 5
	deleteLength  = ^uint32(0)
	journalHeader = len(journalMagic) + sha256.Size
	maxJournal    = journalHeader + maxPayload + entryHeader*len(paths)
)

type change struct {
	id   int
	data []byte // nil means delete, not the JSON literal null
}

func validJSON(data []byte) bool { return utf8.Valid(data) && json.Valid(data) }

// The journal is magic/version, SHA-256 of the body, then ordered entries:
// one byte path ID, four bytes big-endian length (all ones for deletion), and
// exact JSON bytes. Path IDs are the immutable positions in the v1 whitelist.
// This checksum detects corruption, not tampering by the trusted local owner.
func encodeJournal(changes []change) []byte {
	size := journalHeader + entryHeader*len(changes)
	for _, c := range changes {
		size += len(c.data)
	}
	record := make([]byte, journalHeader, size)
	copy(record, journalMagic)
	for _, c := range changes {
		length := uint32(len(c.data))
		if c.data == nil {
			length = deleteLength
		}
		record = append(record, byte(c.id))
		record = binary.BigEndian.AppendUint32(record, length)
		record = append(record, c.data...)
	}
	sum := sha256.Sum256(record[journalHeader:])
	copy(record[len(journalMagic):], sum[:])
	return record
}

func decodeJournal(record []byte) ([]change, error) {
	if len(record) < journalHeader || len(record) > maxJournal || !bytes.HasPrefix(record, []byte(journalMagic)) {
		return nil, fmt.Errorf("invalid journal header or unsupported version")
	}
	body := record[journalHeader:]
	sum := sha256.Sum256(body)
	if !bytes.Equal(record[len(journalMagic):journalHeader], sum[:]) {
		return nil, fmt.Errorf("journal checksum mismatch")
	}
	changes := make([]change, 0, len(paths))
	last, total := -1, 0
	for len(body) != 0 {
		if len(body) < entryHeader {
			return nil, fmt.Errorf("truncated journal entry")
		}
		id, length := int(body[0]), binary.BigEndian.Uint32(body[1:entryHeader])
		body = body[entryHeader:]
		if id <= last || id >= len(paths) {
			return nil, fmt.Errorf("invalid or unordered journal path ID")
		}
		last = id
		c := change{id: id}
		if length != deleteLength {
			if length > uint32(len(body)) || length > uint32(maxPayload-total) {
				return nil, fmt.Errorf("invalid journal entry length")
			}
			c.data, body = body[:length], body[length:]
			if !validJSON(c.data) {
				return nil, fmt.Errorf("invalid JSON in journal entry for %s", paths[id])
			}
			total += int(length)
		}
		changes = append(changes, c)
	}
	if len(changes) == 0 {
		return nil, fmt.Errorf("empty transaction journal")
	}
	return changes, nil
}

func loadJournal(backup *os.File) ([]change, error) {
	if backup == nil {
		return nil, nil
	}
	f, err := openFile(backup, journalName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readLimited(f, maxJournal)
	if err != nil {
		return nil, err
	}
	return decodeJournal(data)
}
