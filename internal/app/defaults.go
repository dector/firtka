package app

import "time"

const (
	DemoServicePort = "18081"
	DemoServiceURL  = "http://localhost:" + DemoServicePort
	shutdownTimeout = 30 * time.Second
)

func NewWithDefaults() *AppCfg {
	return &AppCfg{
		Port:         18080,
		ClientID:     "basic",
		ClientSecret: "basic-demo-only",
		RedirectURI:  DemoServiceURL + "/callback",
	}
}
