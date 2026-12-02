# rdkFlow - Frontend Documentation

## Overview
rdkFlow is a complete network intelligence platform with DDoS detection and reverse proxy capabilities. This frontend is built with **React JS**, **Tailwind CSS**, and **TanStack Table**, featuring a professional Noction-inspired sidebar that is collapsible.

## Technologies Used

- **React 19** - UI library
- **Vite** - Build tool and dev server
- **Tailwind CSS 3** - Utility-first CSS framework
- **TanStack Table** - Headless table component for React
- **Material-UI (MUI)** - React UI component library
- **Iconify** - Icon provider supporting multiple icon sets (MDI, Feather, etc.)
- **PostCSS** - CSS processing with autoprefixer

## Project Structure

```
/opt/rdk/frontend/
├── index.html          # HTML entry point
├── vite.config.js      # Vite configuration
├── tailwind.config.js  # Tailwind CSS configuration
├── postcss.config.js   # PostCSS configuration
├── src/
│   ├── main.jsx        # React entry point
│   ├── App.jsx         # Main application component
│   └── index.css       # Tailwind CSS directives
├── public/
│   └── favicon.ico     # Favicon from denck.pro
└── package.json        # Dependencies and scripts
```

## Setup & Installation

### Prerequisites
- Node.js v22+
- npm v10+

### Installation

```bash
# Clone the repository
git clone https://github.com/rsdenck/rdkflow.git

# Navigate to frontend directory
cd /opt/rdk/frontend

# Install dependencies
npm install

# Install Tailwind CSS (already included)
# npm install -D tailwindcss postcss autoprefixer

# Initialize Tailwind config
npx tailwindcss init -p

# Start development server
npm run dev

# Build for production
npm run build
```

### Development Server

The development server runs at `http://localhost:5173/` by default.

**Features:**
- Hot Module Replacement (HMR)
- API proxy to Go backend at `http://127.0.0.1:9292/api`
- Tailwind CSS with Just-In-Time mode
- Iconify icons from CDN

### Production Build

```bash
npm run build
```

The build output is in the `dist/` directory:
- `index.html` - HTML entry point
- `assets/` - JS and CSS bundles
- `favicon.ico` - Site favicon

The production build proxies API requests to the Go backend at port 9292.

## API Integration

The frontend proxies API requests to the Go backend (`rdkflowd`) running on port 9292.

**Proxy Configuration:**
- Development: Vite dev server proxies `/api` to `http://127.0.0.1:9292`
- Production: Build output expects the Go backend to serve static files

**Available API Endpoints:**

| Endpoint | Description |
|----------|-------------|
| `/api/health` | Service health check |
| `/metrics` | Prometheus metrics |
| `/version` | Service version |
| `/api/session` | Session management |
| `/api/stats` | Statistics data |
| `/api/v1/ddos/status` | DDoS status |
| `/api/v1/ddos/overview` | DDoS overview |
| `/api/v1/ddos/detections` | DDoS detections |
| `/api/v1/ddos/incidents` | DDoS incidents |

## Sidebar Design

The sidebar features a professional **Noction Flow Analyzer**-inspired design with the following characteristics:

- **Dark theme** with orange accent (`#ff6a00`)
- **Collapsible** - reduces from 260px to 72px on toggle
- **Organized navigation groups** with collapsible sections
- **Iconify icons** - supports multiple icon sets via CDN
- **Responsive** - adapts to mobile screen sizes
- **Topbar** - clock, user info, and logout button

### Sidebar States

| State | Width | Description |
|-------|-------|-------------|
| Expanded | 260px | Full sidebar with labels |
| Collapsed | 72px | Icon-only mode, labels hidden |

### Navigation Groups

The sidebar is organized into groups:

1. **Visão Geral** - Main dashboard link
2. **Traffic Intel** - Flows, Conversations, Applications
3. **Segurança** - DDoS Overview, Live Detection, Incidents
4. **Infraestrutura** - SNMP, Devices, Exporters
5. **Roteamento** - BGP, Probes
6. **Admin** - Users

## Favicon

The favicon is sourced from `denck.pro/s/doc` and stored at `/opt/rdk/frontend/public/favicon.ico`. The favicon was downloaded and converted to ICO format for browser compatibility.

## Customization

### Colors

The color palette is defined in `tailwind.config.js`:

```js
colors: {
  bg: '#09090b',
  surface: '#0f0f12',
  border: '#1f1f23',
  text: '#f4f4f5',
  'text-sec': '#a1a1aa',
  muted: '#71717a',
  accent: '#ff6a00',
  'accent-hover': '#e55a00',
  success: '#22c55e',
  warning: '#f59e0b',
  danger: '#ef4444',
  info: '#3b82f6',
}
```

### Icons

Icons are provided via **Iconify** with CDN support. To add new icons:

```jsx
import { Icon } from '@iconify/react'

// Use any Iconify icon
<Icon icon="mdi:chart-sankey" className="w-5 h-5" />
```

Or use Material Design icons:
```jsx
<Icon icon="material-symbols:dashboard" className="w-5 h-5" />
```

## Roadmap

- [x] React JS frontend with Tailwind CSS
- [x] TanStack Table integration
- [x] Collapsible Noction-style sidebar
- [x] DDoS detection table
- [x] API proxy to Go backend
- [x] Production build configuration
- [ ] ClickHouse/PostgreSQL integration
- [ ] OIDC authentication
- [ ] Advanced ECharts graphs
- [ ] Docker deployment