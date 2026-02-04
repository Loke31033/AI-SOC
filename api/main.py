"""
AI-SOC API Backend
==================
FastAPI server providing REST endpoints for the SOC system.

Endpoints:
- POST /analyze - Analyze new logs
- GET /incidents - Get detected incidents
- GET /incident/{id} - Get specific incident details
- POST /copilot/analyze - AI Copilot analysis
- GET /stats - System statistics
"""

from fastapi import FastAPI, HTTPException, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict
from fastapi.responses import JSONResponse
from fastapi.encoders import jsonable_encoder
import numpy as np
import math
import pandas as pd
import json
import os
import sys
from datetime import datetime
import logging

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ingestion.log_parser import LogParser, normalize_logs
from features.feature_engineering import SecurityFeatureEngineer
from models.ueba import UEBADetector
from models.alert_classifier import AlertClassifier
from correlation.attack_chain import AttackCorrelator, generate_incident_report
from copilot.ai_soc_assistant import SOCCopilot

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="AI-SOC API",
    description="Intelligent Security Operations Center - ML-powered alert triage and incident response",
    version="1.0.0"
)

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

import math

def safe_float(x):
    if x is None:
        return 0.0
    try:
        if math.isnan(x):
            return 0.0
    except:
        pass
    return float(x)

def safe_int(x):
    try:
        return int(x)
    except:
        return 0

def clean_for_json(obj):
    """
    Recursively clean NaN, inf, numpy types for JSON serialization.
    """
    if isinstance(obj, dict):
        return {k: clean_for_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_for_json(v) for v in obj]
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return obj
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return float(obj)
    return obj

def make_json_safe(obj):
    """Convert numpy / pandas objects to JSON-safe Python types."""
    if isinstance(obj, dict):
        return {k: make_json_safe(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [make_json_safe(v) for v in obj]
    elif isinstance(obj, np.integer):
        return int(obj)
    elif isinstance(obj, np.floating):
        if math.isnan(obj) or math.isinf(obj):
            return None
        return float(obj)
    elif isinstance(obj, (pd.Timestamp, datetime)):
        return obj.isoformat()
    elif obj is None:
        return None
    else:
        return obj




# Global state (in production, use database)
class SOCState:
    def __init__(self):
        self.ueba_model = None
        self.classifier_model = None
        self.correlator = AttackCorrelator()
        self.copilot = None
        self.incidents = []
        self.stats = {
            'total_events': 0,
            'benign_count': 0,
            'suspicious_count': 0,
            'critical_count': 0,
            'incident_count': 0
        }

state = SOCState()

# -------------------------------------------------------
# Load existing incidents from disk (on API startup)
# -------------------------------------------------------
def load_existing_incidents():
    path = "data/processed_logs/incidents.json"
    if os.path.exists(path):
        with open(path, "r") as f:
            state.incidents = json.load(f)
            logger.info(f"Loaded {len(state.incidents)} existing incidents")

def to_python(obj):
    """Convert numpy / pandas values to JSON-safe Python types."""
    if obj is None:
        return None
    if hasattr(obj, "item"):
        return obj.item()
    return obj



# Pydantic models
class LogEntry(BaseModel):
    timestamp: str
    user: str
    source_ip: str
    event_type: str
    message: str
    host: Optional[str] = "unknown"

class AnalysisRequest(BaseModel):
    logs: List[LogEntry]

class IncidentAnalysisRequest(BaseModel):
    incident_id: str


# Startup: Load models
@app.on_event("startup")
async def load_models():
    """Load trained ML models on startup."""
    logger.info("Loading AI-SOC models...")
    
    try:
        # Load UEBA model
        ueba_path = "models/ueba_model.pkl"
        if os.path.exists(ueba_path):
            state.ueba_model = UEBADetector()
            state.ueba_model.load_model(ueba_path)
            logger.info("✓ UEBA model loaded")
        else:
            logger.warning("UEBA model not found. Run training first.")
        
        # Load Alert Classifier
        classifier_path = "models/alert_classifier.pkl"
        if os.path.exists(classifier_path):
            state.classifier_model = AlertClassifier()
            state.classifier_model.load_model(classifier_path)
            logger.info("✓ Alert Classifier loaded")
        else:
            logger.warning("Alert Classifier not found. Run training first.")
        
        # Initialize AI Copilot
        try:
            state.copilot = SOCCopilot(provider='anthropic', api_key=None)
            logger.info("✓ AI Copilot initialized (mock mode)")
        except Exception as e:
            logger.warning(f"AI Copilot unavailable: {e}")
            state.copilot = None

 # Load existing incidents (if available)
        load_existing_incidents()

        logger.info("AI-SOC API ready!")

    except Exception as e:
        logger.error(f"Model loading failed: {e}")




# Health check
@app.get("/")
async def root():
    """API health check."""
    return {
        "status": "online",
        "service": "AI-SOC API",
        "version": "1.0.0",
        "models_loaded": {
            "ueba": state.ueba_model is not None,
            "classifier": state.classifier_model is not None,
            "copilot": state.copilot is not None
        }
    }


# Main analysis endpoint
@app.post("/analyze")
async def analyze_logs(request: AnalysisRequest):
    """
    Analyze security logs through complete AI-SOC pipeline.
    
    Steps:
    1. Feature engineering
    2. UEBA anomaly detection
    3. Alert classification
    4. Incident correlation
    """
    if not state.ueba_model or not state.classifier_model:
        raise HTTPException(status_code=503, detail="Models not loaded. Train models first.")
    
    try:
        # Convert to DataFrame
        logs_data = [log.dict() for log in request.logs]
        df = pd.DataFrame(logs_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        logger.info(f"Analyzing {len(df)} log entries...")
        
        # Feature engineering
        engineer = SecurityFeatureEngineer()
        df_featured = engineer.create_ml_features(df)
        
        # UEBA detection
        df_with_ueba = state.ueba_model.predict(df_featured)
        
        # Alert classification
        df_predictions = state.classifier_model.predict(df_with_ueba)
        
        # Correlation
        incidents = state.correlator.correlate_all(df_predictions)
        
        # Update stats
        state.stats['total_events'] += len(df)
        state.stats['benign_count'] += (df_predictions['alert_severity'] == 0).sum()
        state.stats['suspicious_count'] += (df_predictions['alert_severity'] == 1).sum()
        state.stats['critical_count'] += (df_predictions['alert_severity'] == 2).sum()
        state.stats['incident_count'] += len(incidents)
        
        # Store incidents
        if len(incidents) > 0:
            state.incidents.extend(incidents.to_dict('records'))
        
        # Response summary
        response = {
           "success": True,
           "events_analyzed": safe_int(len(df)),
           "alerts": {
             "benign": safe_int((df_predictions['alert_severity'] == 0).sum()),
             "suspicious": safe_int((df_predictions['alert_severity'] == 1).sum()),
             "critical": safe_int((df_predictions['alert_severity'] == 2).sum())
    },
    "incidents_detected": safe_int(len(incidents)),
    "incidents": incidents.fillna("").to_dict("records") if len(incidents) > 0 else [],
    "anomalies": {
        "count": safe_int((df_with_ueba['ueba_is_anomaly'] == 1).sum()),
        "avg_score": safe_float(df_with_ueba['ueba_anomaly_score'].mean())
    }
}

        
        safe_response = clean_for_json(response)
        return JSONResponse(content=jsonable_encoder({
          "total_events": int(state.stats.get("total_events", 0)),
          "benign_count": int(state.stats.get("benign_count", 0)),
          "suspicious_count": int(state.stats.get("suspicious_count", 0)),
          "critical_count": int(state.stats.get("critical_count", 0)),
          "incident_count": int(state.stats.get("incident_count", 0)),
          "models_status": {
             "ueba": "loaded" if state.ueba_model else "not loaded",
             "classifier": "loaded" if state.classifier_model else "not loaded",
             "copilot": "available" if state.copilot else "unavailable"
    }
}))


    
    except Exception as e:
        logger.error(f"Analysis failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# Get all incidents
@app.get("/incidents")
async def get_incidents(severity: Optional[str] = None, limit: int = 100):
    """Get list of detected incidents."""
    
    incidents = state.incidents.copy()
    
    # Filter by severity
    if severity:
        incidents = [i for i in incidents if i.get('severity') == severity]
    
    # Limit results
    incidents = incidents[-limit:]
    
    safe_incidents = make_json_safe(incidents)

    return {
       "count": len(safe_incidents),
       "incidents": safe_incidents
}


# Get specific incident
@app.get("/incident/{incident_id}")
async def get_incident(incident_id: str):
    """Get details for specific incident."""
    
    incident = next((i for i in state.incidents if i['incident_id'] == incident_id), None)
    
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    return make_json_safe(incident)



# AI Copilot analysis
@app.post("/copilot/analyze")
async def copilot_analyze(request: IncidentAnalysisRequest):
    """Get AI Copilot analysis for an incident."""
    
    if not state.copilot:
        raise HTTPException(status_code=503, detail="AI Copilot not initialized")
    
    # Find incident
    incident = next((i for i in state.incidents if i['incident_id'] == request.incident_id), None)
    
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    try:
        # Get AI analysis
        analysis = state.copilot.analyze_incident(incident)
        
        # Generate playbook
        playbook = state.copilot.generate_playbook(incident)
        
        return {
            "incident_id": request.incident_id,
            "analysis": analysis,
            "playbook": playbook
        }
    
    except Exception as e:
        logger.error(f"Copilot analysis failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# System statistics
@app.get("/stats")
async def get_stats():
    """Get system statistics (JSON-safe)."""

    total_events = int(state.stats.get("total_events", 0))

    if total_events > 0:
        alert_reduction_rate = (
            state.stats.get("benign_count", 0) / total_events
        ) * 100
    else:
        alert_reduction_rate = 0.0   # ✅ avoid NaN

    return {
        "total_events": int(state.stats.get("total_events", 0)),
        "benign_count": int(state.stats.get("benign_count", 0)),
        "suspicious_count": int(state.stats.get("suspicious_count", 0)),
        "critical_count": int(state.stats.get("critical_count", 0)),
        "incident_count": int(state.stats.get("incident_count", 0)),
        "alert_reduction_rate": round(float(alert_reduction_rate), 2),
        "models_status": {
            "ueba": "loaded" if state.ueba_model else "not loaded",
            "classifier": "loaded" if state.classifier_model else "not loaded",
            "copilot": "available" if state.copilot else "unavailable"
        }
    }



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
