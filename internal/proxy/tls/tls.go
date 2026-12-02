package tls

import (
	"crypto/tls"
	"log"
	"os"
	"path/filepath"
	"strings"
)

type Manager struct {
	certs []tls.Certificate
}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) LoadCertificates(certDir string) error {
	files, err := os.ReadDir(certDir)
	if err != nil {
		return err
	}

	for _, f := range files {
		if f.IsDir() {
			continue
		}
		name := f.Name()
		if strings.HasSuffix(name, ".crt") || strings.HasSuffix(name, ".pem") {
			certPath := filepath.Join(certDir, name)
			keyPath := filepath.Join(certDir, strings.TrimSuffix(name, filepath.Ext(name)) + ".key")

			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				log.Printf("Aviso: não foi possível carregar certificado %s: %v", certPath, err)
				continue
			}
			m.certs = append(m.certs, cert)
			log.Printf("Certificado carregado: %s", certPath)
		}
	}

	return nil
}

func (m *Manager) GetCertificates() []tls.Certificate {
	return m.certs
}
