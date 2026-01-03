# Auto Daifend Frontend

Production-grade React frontend for the Automotive Cybersecurity Platform.

## Features

- 🎨 Modern, responsive UI with Material-UI
- 🔐 JWT-based authentication
- 📊 Interactive dashboards and visualizations
- 🔍 Real-time data with React Query
- 📱 Mobile-responsive design
- 🚀 Fast development with Vite

## Tech Stack

- **React 18** - UI framework
- **TypeScript** - Type safety
- **Material-UI (MUI)** - Component library
- **React Router** - Routing
- **React Query** - Data fetching and caching
- **Recharts** - Data visualization
- **Zustand** - State management
- **Vite** - Build tool

## Getting Started

### Prerequisites

- Node.js 18+
- npm or yarn

### Installation

```bash
cd frontend
npm install
```

### Development

```bash
npm run dev
```

The app will be available at http://localhost:3000

### Build

```bash
npm run build
```

### Environment Variables

Create a `.env` file:

```env
VITE_API_BASE_URL=http://localhost:8000/api/v1
```

## Project Structure

```
src/
├── api/              # API client and endpoints
├── components/        # Reusable components
├── pages/            # Page components
├── store/            # State management
├── theme.ts          # MUI theme configuration
└── App.tsx           # Main app component
```

## Features

### Dashboard
- Overview metrics
- Risk heatmap visualization
- Recent projects

### Projects
- Create, view, edit, delete projects
- Project details with scans, vulnerabilities, threats

### Scans
- Create and manage scans
- View scan results
- Real-time scan status

### Vulnerabilities
- List and filter vulnerabilities
- Detailed vulnerability view with AI explanations
- Generate remediations

### Compliance
- Compliance scorecards
- Multi-standard support
- Compliance check details

### Threats
- Threat analysis (TARA)
- Threat details with mitigation strategies
- AI-powered explanations

### Remediations
- View generated remediations
- Apply remediations
- Verification status

### Reports
- Generate PDF reports
- Download risk heatmaps
- Compliance scorecards

### Audit Logs
- View audit trail
- Filter by event type, user, resource

## API Integration

All API calls are handled through the `api/` directory. The API client automatically:
- Adds authentication tokens
- Handles errors
- Redirects on 401 (unauthorized)

## Authentication

The app uses JWT tokens stored in Zustand with persistence. Tokens are automatically added to API requests.

## Development Tips

- Use React Query DevTools in development
- Check browser console for API errors
- Use Material-UI theme customization for styling
- Follow TypeScript strict mode guidelines

