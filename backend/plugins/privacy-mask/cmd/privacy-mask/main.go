package main

import (
	pluginv1 "github.com/Wei-Shaw/sub2api/pkg/pluginapi/v1"
	"github.com/Wei-Shaw/sub2api/plugins/privacy-mask/internal/plugin"
)

func main() {
	pluginv1.ServeContent(plugin.New())
}
