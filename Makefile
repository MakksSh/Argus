# Use Go 1.27.5 on PATH or pass GO=/path/to/go.
GO ?= go
XRAY_SRC ?=
export GO XRAY_SRC

.PHONY: package xray

package:
	bash scripts/package.sh package

# Build the pinned core alone, without loading the Argus module.
xray:
	bash scripts/package.sh xray
