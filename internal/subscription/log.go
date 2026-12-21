package subscription

import xlog "github.com/xtls/xray-core/common/log"

// SilenceCoreLogs is installed once by the CLI. Never expose converter diagnostics.
func SilenceCoreLogs() { xlog.RegisterHandler(discardHandler{}) }

type discardHandler struct{}

func (discardHandler) Handle(xlog.Message) {}
