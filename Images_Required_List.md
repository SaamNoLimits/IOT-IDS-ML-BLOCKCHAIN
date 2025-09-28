# Required Images for CyberGuard IoT IDS Presentation

This document lists all the images and logos you need to add manually to the `images/` folder for the LaTeX presentation.

## Directory Structure
Create the following directory structure in your project:
```
/home/saamnolimits/Desktop/pfa test/
├── images/
│   ├── logos/
│   ├── screenshots/
│   ├── diagrams/
│   └── charts/
```

## Technology Logos (Small - 0.8cm height recommended)

### 1. Programming Languages & Frameworks
- **python_logo.png** - Python programming language logo
  - Source: https://www.python.org/community/logos/
  - Use: Official Python logo (blue and yellow)

- **react_logo.png** - React JavaScript library logo
  - Source: https://reactjs.org/
  - Use: Official React logo (blue atom symbol)

- **typescript_logo.png** - TypeScript language logo
  - Source: https://www.typescriptlang.org/
  - Use: Official TypeScript logo (blue TS)

### 2. Backend Technologies
- **flask_logo.png** - Flask web framework logo
  - Source: https://flask.palletsprojects.com/
  - Use: Flask logo (simple black text or icon)

- **lightgbm_logo.png** - LightGBM machine learning logo
  - Source: https://lightgbm.readthedocs.io/
  - Use: LightGBM official logo or create simple text logo

- **sqlite_logo.png** - SQLite database logo
  - Source: https://www.sqlite.org/
  - Use: Official SQLite feather logo

### 3. Security & Blockchain
- **blockchain_logo.png** - Blockchain technology logo
  - Source: Create or find generic blockchain icon
  - Use: Chain links or block diagram icon

- **security_logo.png** - Security/cybersecurity logo
  - Source: Create or find shield icon
  - Use: Shield with lock or security symbol

## Main Project Logo

### 4. Project Branding
- **cyberguard_logo.png** - Main CyberGuard project logo (2-3cm height)
  - Create a custom logo with:
    - Shield or security symbol
    - "CyberGuard" text
    - Cybersecurity color scheme (blue/cyan)
    - Professional appearance

## Dashboard Screenshots (Full width recommended)

### 5. Interface Screenshots
- **dashboard_overview.png** - Main dashboard overview
  - Take screenshot of your running HTML dashboard at localhost:5000
  - Show real-time statistics and attack feed

- **html_dashboard.png** - HTML/CSS/JS dashboard interface
  - Screenshot of the primary dashboard interface
  - Include navigation tabs and main content area

- **react_dashboard.png** - React/TypeScript dashboard interface
  - Screenshot of the React dashboard at localhost:3001
  - Show modern UI components and charts

## System Diagrams

### 6. Architecture Diagrams
- **system_architecture.png** - Overall system architecture
  - Create diagram showing:
    - Frontend (HTML + React)
    - Backend (Flask + Python)
    - Database (SQLite)
    - ML Engine (LightGBM)
    - Data flow arrows

- **tech_stack.png** - Technology stack visualization
  - Layer diagram showing:
    - Frontend layer (React, HTML, CSS, JS)
    - Backend layer (Python, Flask, Socket.IO)
    - Data layer (SQLite, LightGBM)
    - Infrastructure layer

### 7. ML & Security Diagrams
- **ml_pipeline.png** - Machine learning pipeline
  - Flowchart showing:
    - Data input → Preprocessing → Model → Classification → Output
    - Feature extraction steps
    - Model training process

- **blockchain_structure.png** - Blockchain structure diagram
  - Visual showing:
    - Linked blocks with hashes
    - Block contents (attack data)
    - Hash chain verification
    - Merkle tree structure

### 8. Network & Threat Diagrams
- **iot_threats.png** - IoT threat landscape
  - Network diagram showing:
    - IoT devices (cameras, sensors, etc.)
    - Attack vectors (arrows pointing to devices)
    - Threat types labeled

- **attack_taxonomy.png** - Attack classification tree
  - Hierarchical diagram showing:
    - 7 main attack categories
    - Sub-categories under each
    - Color coding by severity

## Analytics & Performance Charts

### 9. Data Visualization
- **analytics_charts.png** - Sample analytics charts
  - Screenshot or mockup showing:
    - Attack distribution pie chart
    - Timeline graphs
    - Performance metrics

- **accuracy_metrics.png** - ML model performance
  - Charts showing:
    - Accuracy percentages
    - Confusion matrix
    - ROC curves
    - Performance benchmarks

- **performance_metrics.png** - System performance charts
  - Graphs showing:
    - Processing speed (packets/second)
    - Memory usage over time
    - Response time metrics
    - Throughput statistics

## Database & Component Diagrams

### 10. Technical Diagrams
- **database_schema.png** - Database structure
  - Entity-relationship diagram showing:
    - Tables and relationships
    - Key fields
    - Data flow

- **component_hierarchy.png** - React component structure
  - Tree diagram showing:
    - Component relationships
    - Props flow
    - Component organization

## Use Cases & Business

### 11. Application Scenarios
- **use_cases.png** - Real-world applications
  - Infographic showing:
    - Enterprise, Smart Home, Industrial IoT
    - Healthcare, Smart City scenarios
    - Icons for each use case

- **roadmap.png** - Development timeline
  - Timeline diagram showing:
    - Q1-Q4 2024 milestones
    - Feature releases
    - Development phases

## Demo & Contact

### 12. Interactive Elements
- **demo_screenshot.png** - Live demo interface
  - Screenshot of running system showing:
    - Real-time attack detection
    - Live statistics
    - Interactive elements

- **qr_code.png** - Demo access QR code
  - Generate QR code linking to:
    - Demo URL or GitHub repository
    - Contact information

- **contact_qr.png** - Contact information QR code
  - QR code with:
    - Website URL
    - Email contact
    - Social media links

## Image Creation Tips

### For Logos:
- Use vector formats (SVG) when possible, convert to PNG
- Maintain aspect ratios
- Use transparent backgrounds
- Ensure high resolution (300 DPI minimum)

### For Screenshots:
- Use high resolution (1920x1080 or higher)
- Crop to show relevant content
- Ensure good contrast and readability
- Remove sensitive information

### For Diagrams:
- Use tools like:
  - Draw.io (free online)
  - Lucidchart
  - Visio
  - Canva (for infographics)
- Maintain consistent color scheme
- Use clear, readable fonts
- Include legends where necessary

### Color Scheme Recommendations:
- Primary: Dark blue (#003366)
- Secondary: Cyan (#00CCCC)
- Accent: Gray (#404040)
- Success: Green (#009954)
- Warning: Red (#CC0033)

## Compilation Instructions

After adding all images to the `images/` folder:

1. **Install LaTeX** (if not already installed):
   ```bash
   sudo apt-get install texlive-full  # Ubuntu/Debian
   # or
   brew install --cask mactex  # macOS
   ```

2. **Compile the presentation**:
   ```bash
   cd "/home/saamnolimits/Desktop/pfa test"
   pdflatex CyberGuard_IoT_IDS_Presentation.tex
   pdflatex CyberGuard_IoT_IDS_Presentation.tex  # Run twice for references
   ```

3. **View the PDF**:
   ```bash
   evince CyberGuard_IoT_IDS_Presentation.pdf  # Linux
   # or
   open CyberGuard_IoT_IDS_Presentation.pdf  # macOS
   ```

## Alternative: Using Online LaTeX Editors

If you prefer not to install LaTeX locally:

1. **Overleaf** (https://www.overleaf.com/)
   - Upload the .tex file
   - Create images folder and upload images
   - Compile online

2. **ShareLaTeX** or other online editors
   - Similar process to Overleaf

## Missing Images Handling

The LaTeX file includes error handling for missing images. If an image is not found:
- The presentation will still compile
- A placeholder box will appear where the image should be
- You can add images incrementally and recompile

This allows you to:
1. Compile and preview the presentation structure immediately
2. Add images one by one as you create/find them
3. See the final result progressively
