package engine

import "github.com/MakksSh/Argus/internal/storage"

func atomicPrivateWrite(path string, b []byte) error { return storage.WritePrivate(path, b) }
