package main

import (
	"flag"
	"log"
	"os"

	"rdkflow/internal/proxy/config"
	"rdkflow/internal/proxy"
)

func main() {
	configFile := flag.String("config", "", "Caminho para arquivo de configuração")
	listenAddr := flag.String("listen", ":8080", "Endereço para escutar")
	flag.Parse()

	cfg := config.DefaultConfig()
	if *configFile != "" {
		if err := cfg.Load(*configFile); err != nil {
			log.Fatalf("Erro ao carregar configuração: %v", err)
		}
	}

	if listenAddr != nil && *listenAddr != ":8080" {
		cfg.ListenAddr = *listenAddr
	}

	p := proxy.New(cfg)
	if err := p.Start(); err != nil {
		log.Fatalf("Erro ao iniciar rdkproxy: %v", err)
	}

	log.Printf("rdkproxy iniciado em %s", cfg.ListenAddr)

	sigChan := make(chan os.Signal, 1)
	<-sigChan

	if err := p.Stop(); err != nil {
		log.Printf("Erro ao parar rdkproxy: %v", err)
	}
}
