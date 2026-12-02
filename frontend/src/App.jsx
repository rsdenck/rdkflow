import React, { useState, useEffect } from 'react'
import { useTable } from '@tanstack/react-table'
import { Box, Button, Container, Grid, Typography, Card, Chip } from '@mui/material'
import { Shield, TrendingUp, ArrowCircleDown } from '@mui/icons-material'
import { Icon } from '@iconify/react'

// Sample data for DDoS detection
const rows = [
  { id: '1', src_ip: '10.0.0.1', dst_ip: '10.0.0.2', attack_type: 'UDP Flood', pps: 12345, status: 'danger', progress: 85 },
  { id: '2', src_ip: '10.0.0.3', dst_ip: '10.0.0.4', attack_type: 'SYN Flood', pps: 67890, status: 'danger', progress: 92 },
  { id: '3', src_ip: '10.0.0.5', dst_ip: '10.0.0.6', attack_type: 'HTTP Flood', pps: 23456, status: 'warning', progress: 67 },
  { id: '4', src_ip: '10.0.0.7', dst_ip: '10.0.0.8', attack_type: 'ICMP Flood', pps: 89012, status: 'danger', progress: 98 },
  { id: '5', src_ip: '10.0.0.9', dst_ip: '10.0.0.10', attack_type: 'DNS Amplification', pps: 34567, status: 'warning', progress: 45 },
  { id: '6', src_ip: '10.0.0.11', dst_ip: '10.0.0.12', attack_type: 'SYN Flood', pps: 12345, status: 'normal', progress: 12 },
]

// Column definitions for TanStack Table
const columns = [
  { accessorKey: 'id', header: 'ID', flex: 1 },
  { accessorKey: 'src_ip', header: 'Source IP', flex: 1.5 },
  { accessorKey: 'dst_ip', header: 'Dest. IP', flex: 1.5 },
  { accessorKey: 'attack_type', header: 'Type', flex: 1.5 },
  { accessorKey: 'pps', header: 'PPS', flex: 1, cell: info => info.getValue().pps.toLocaleString() },
  { 
    accessorKey: 'status', 
    header: 'Status', 
    flex: 1, 
    cell: info => {
      const status = info.getValue().status
      const statusMap = { normal: 'Normal', warning: 'Aviso', danger: 'Ataque' }
      const statusColor = { normal: 'green', warning: 'orange', danger: 'red' }
      return (
        <Chip label={statusMap[status]} color={statusColor[status] || 'gray'} size="small" />
      )
    }
  },
  { 
    accessorKey: 'progress', 
    header: 'Progresso', 
    flex: 1, 
    cell: info => {
      const p = info.getValue().progress
      return (
        <Box component="div" sx={{ height: 8, borderRadius: 4, backgroundColor: 'rgba(255,255,255,0.1)', overflow: 'hidden' }}>
          <Box component="div" sx={{ height: 8, borderRadius: 4, width: `${p}%`, backgroundColor: p > 80 ? 'red' : p > 50 ? 'orange' : 'green' }} />
        </Box>
      )
    }
  },
]

export default function App() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [theme, setTheme] = useState('dark')

  // TanTable setup
  const table = useTable({ columns, data: rows })

  useEffect(() => {
    // Clock update
    const updateClock = () => {
      const el = document.getElementById('clock-display')
      if (el) {
        el.textContent = new Date().toLocaleTimeString('pt-BR', {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        })
      }
    }
    updateClock()
    const interval = setInterval(updateClock, 1000)
    return () => clearInterval(interval)
  }, [])

  const toggleSidebar = () => setSidebarCollapsed(!sidebarCollapsed)

  return (
    <html lang="pt-BR">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>rdkFlow - Network Intelligence</title>
        <link rel="icon" href="/favicon.ico" />
        <link rel="stylesheet" href="/tailwind.css" />
      </head>
      <body class="bg-gray-900 text-white min-h-screen">
        <div class="flex h-screen">
          {/* Sidebar */}
          <aside 
            className={`fixed left-0 top-0 bottom-0 w-64 transition-all duration-300 ${sidebarCollapsed ? 'w-16' : 'w-64'}`}
            style={{ backgroundColor: '#0a0a0d', color: '#f4f4f5' }}
          >
            <div className="p-4 border-b border-[#1f1f23] flex items-center gap-3">
              <Icon icon="Sankey" className="w-5 h-5 text-accent" />
              <h1 className="font-display text-lg font-bold tracking-tight">rdk<span className="text-accent">flow</span></h1>
            </div>
            <nav className="flex-1 overflow-y-auto p-2">
              <div className="nav-group mb-4">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Visão Geral</div>
                <Button
                  onClick={() => window.location.hash = ''}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-[#ff6a00] flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:chart-sankey" className="w-4 h-4" />
                  <span className="sidebar-label">Visão Geral</span>
                </Button>
              </div>

              <div className="nav-group">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Traffic Intel</div>
                <Button
                  onClick={() => window.location.hash = 'flows'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:swap-horizontal" className="w-4 h-4" /> Flows
                </Button>
                <Button
                  onClick={() => window.location.hash = 'conversations'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:exchange" className="w-4 h-4" /> Conversations
                </Button>
                <Button
                  onClick={() => window.location.hash = 'applications'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:application" className="w-4 h-4" /> Aplicações
                </Button>
              </div>

              <div className="nav-group">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Segurança</div>
                <Button
                  onClick={() => window.location.hash = 'ddos-overview'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:shield-alert" className="w-4 h-4" /> DDoS Overview
                </Button>
                <Button
                  onClick={() => window.location.hash = 'ddos-live-detection'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:heart-pulse" className="w-4 h-4" /> Detecção Ao Vivo
                </Button>
                <Button
                  onClick={() => window.location.hash = 'ddos-incident-history'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:history" className="w-4 h-4" /> Histórico
                </Button>
              </div>

              <div className="nav-group">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Infraestrutura</div>
                <Button
                  onClick={() => window.location.hash = 'snmp'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:access-point-network" className="w-4 h-4" /> SNMP
                </Button>
                <Button
                  onClick={() => window.location.hash = 'devices'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:router" className="w-4 h-4" /> Dispositivos
                </Button>
                <Button
                  onClick={() => window.location.hash = 'exporters'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:server-network" className="w-4 h-4" /> Exportadores
                </Button>
              </div>

              <div className="nav-group">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Roteamento</div>
                <Button
                  onClick={() => window.location.hash = 'bgp'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:transfer" className="w-4 h-4" /> BGP
                </Button>
                <Button
                  onClick={() => window.location.hash = 'probes'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:ping" className="w-4 h-4" /> Probes
                </Button>
              </div>

              <div className="nav-group">
                <div className="nav-group-title text-xs uppercase text-[#71717a] font-medium tracking-wider">Admin</div>
                <Button
                  onClick={() => window.location.hash = 'users'}
                  className="nav-item w-full justify-start px-3 py-2 rounded mb-2 text-sm text-[#a1a1aa] hover:bg-[#16161e] hover:text-text flex items-center gap-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon icon="mdi:account-cog" className="w-4 h-4" /> Usuários
                </Button>
              </div>

              <div className="p-3 border-t border-[#1f1f23] mt-auto">
                <Button
                  onClick={toggleSidebar}
                  className="w-full justify-start px-3 py-2 rounded text-sm text-[#7171aa] hover:bg-[#16161e] mb-2"
                  style={{ textDecoration: 'none' }}
                >
                  <Icon 
                    icon={sidebarCollapsed ? 'mdi:menu-expand' : 'mdi:menu'} 
                    className="w-4 h-4 transition-transform" 
                  />
                  <span className="hidden sm:inline">{sidebarCollapsed ? 'Menu' : 'Fechar'}</span>
                </Button>
              </div>
            </nav>
          </aside>

          {/* Main Content */}
          <main className="flex-1 p-6 ml-64 transition-all duration-300 @media (max-width: 1024px) ml-16">
            <Container maxWidth="lg" className="bg-[#0f0f12] rounded-lg p-6 mb-6">
              <Typography variant="h4" component="h2" mb-4>
                painel de controle rdkFlow
              </Typography>
              <Typography variant="body2" color="text.secondary">
                Plataforma completa de inteligência de rede • v4.3.0
              </Typography>
            </Container>

            {/* KPI Cards Grid */}
            <Grid container spacing={4} className="mb-6">
              <Grid item xs={12} sm={6} md={4} lg={4}>
                <Card elevation={3}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                    <Icon icon={TrendingUp} sx={{ color: '#ff6a00' }} />
                    <Typography variant="subtitle1" sx={{ color: '#7171aa' }}>Total Flows</Typography>
                    <Typography variant="h5" sx={{ color: '#f4f4f5' }}>
                      {Math.floor(Math.random() * 500000) + 1000000}
                    </Typography>
                  </Box>
                </Card>
              </Grid>
              <Grid item xs={12} sm={6} md={4} lg={4}>
                <Card elevation={3}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                    <Icon icon={Alert} sx={{ color: '#f59e0b' }} />
                    <Typography variant="subtitle1" sx={{ color: '#7171aa' }}>Alertas Ativos</Typography>
                    <Typography variant="h5" sx={{ color: '#f4f4f5' }}>
                      {Math.floor(Math.random() * 100) + 10}
                    </Typography>
                  </Box>
                </Card>
              </Grid>
              <Grid item xs={12} sm={6} md={4} lg={4}>
                <Card elevation={3}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                    <Icon icon={Shield} sx={{ color: '#ff6a00' }} />
                    <Typography variant="subtitle1" sx={{ color: '#7171aa' }}>Eventos DDoS</Typography>
                    <Typography variant="h5" sx={{ color: '#f4f4f5' }}>
                      {Math.floor(Math.random() * 200) + 50}
                    </Typography>
                  </Box>
                </Card>
              </Grid>
              <Grid item xs={12} sm={6} md={4} lg={4}>
                <Card elevation={3}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                    <Icon icon={Devices} sx={{ color: '#3b82f6' }} />
                    <Typography variant="subtitle1" sx={{ color: '#7171aa' }}>Probes Ativos</Typography>
                    <Typography variant="h5" sx={{ color: '#f4f4f5' }}>
                      {Math.floor(Math.random() * 8) + 4}
                    </Typography>
                  </Box>
                </Card>
              </Grid>
            </Grid>

            {/* DDoS Detection Table using TanStack */}
            <Card elevation={3} sx={{ p: 4 }}>
              <Typography variant="h6" component="h5" mb-4>
                Detecções DDoS em Tempo Real
              </Typography>
              
              <table
                className="w-full bg-[#1a1a1e] rounded-lg overflow-hidden"
                {...table.getTableProps()}
              >
                <thead>
                  {table.getHeaderGroups().map(headerGroup => (
                    <tr {...headerGroup.getHeaderProps()}>
                      {headerGroup.headers.map(header => (
                        <th {...header.getThProps()}>
                          {header.isPlaceholder ? '' : header.renderedLabel}
                        </th>
                      ))}
                    </tr>
                  ))}
                </thead>
                <tbody>
                  {table.getRowModels().map(row => (
                    <tr key={row.id} className="hover:bg-[#1f1f23]">
                      {row.getVisibleCells().map(cell => (
                        <td {...cell.getCellProps()} className="px-4 py-2 text-sm">
                          {cell.renderValue()}
                        </td>
                      ))}
                    </tr>
                  ))}
                  {table.getEmptyRowModel().map(emptyRow => (
                    <tr>
                      <td colSpan={columns.length} className="py-4 text-center text-[#7171aa]">
                        Sem dados disponíveis
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>

            {/* Mode Toggle */}
            <div className="mt-8 p-4 bg-[#1a1a1e] rounded-lg">
              <Typography variant="subtitle1" mb-2>Modo</Typography>
              <Grid container spacing={2}>
                <Grid item>
                  <Button
                    variant="outlined"
                    sx={{ width: '50%' }}
                    onClick={() => setTheme('dark')}
                  >
                    Dark
                  </Button>
                </Grid>
                <Grid item>
                  <Button
                    variant="outlined"
                    sx={{ width: '50%' }}
                    onClick={() => setTheme('light')}
                  >
                    Light
                  </Button>
                </Grid>
              </Grid>
            </div>
          </main>
        </div>

        {/* Sidebar Toggle for Mobile */}
        <div className="fixed left-2 top-2 z-50">
          <Button
            onClick={toggleSidebar}
            className="p-2 rounded bg-[#1a1a1e] hover:bg-[#2a2a3e] text-[#ff6a00]"
            style={{ textDecoration: 'none' }}
          >
            <Icon 
              icon={sidebarCollapsed ? 'mdi:menu-expand' : 'mdi:menu'} 
              className="w-5 h-5" 
            />
          </Button>
        </div>
      </body>
    </html>
  )
}