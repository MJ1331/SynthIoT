# backend/main.py
from typing import Annotated, Dict, Any, Optional, List
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uuid
from datetime import datetime
import firebase_admin
from firebase_admin import credentials, auth, firestore
from firebase_admin.exceptions import FirebaseError

# --- CONFIGURATION: set these before running ---
SERVICE_ACCOUNT_KEY_PATH = "firebase_service_account.json"  # <-- path to your service account JSON
ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    # add other allowed origins if needed
]

# --- FIREBASE ADMIN INITIALIZATION (Firestore) ---
def initialize_firebase_admin():
    """
    Initializes Firebase Admin SDK (Auth + Firestore).
    Safe to call multiple times; only initializes once.
    """
    try:
        firebase_admin.get_app()
        return
    except ValueError:
        pass
    except Exception as e:
        raise RuntimeError(f"FATAL ERROR during Firebase check: {e}")

    try:
        cred = credentials.Certificate(SERVICE_ACCOUNT_KEY_PATH)
        firebase_admin.initialize_app(cred)
        firestore.client()
        print("--- Firebase Admin SDK (Auth + Firestore) initialized successfully ---")
    except FileNotFoundError:
        raise RuntimeError(f"FATAL ERROR: Service account key not found at {SERVICE_ACCOUNT_KEY_PATH}")
    except Exception as e:
        raise RuntimeError(f"FATAL ERROR initializing Firebase: {e}")

# --- AUTH DEPENDENCY (verifies Firebase ID token) ---
bearer_scheme = HTTPBearer(auto_error=False)

async def get_current_user(
    token_credentials: Annotated[
        Optional[HTTPAuthorizationCredentials], Depends(bearer_scheme)
    ],
) -> Dict[str, Any]:
    """
    FastAPI dependency that ensures Firebase SDK is initialized and verifies the ID token.
    Returns decoded token (claims) on success.
    """
    try:
        initialize_firebase_admin()
    except RuntimeError as e:
        print(f"FATAL CONFIGURATION ERROR: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: Firebase SDK failed to load.",
        )

    if not token_credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: Bearer token missing.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    id_token = token_credentials.credentials
    try:
        decoded_token = auth.verify_id_token(id_token)
        return decoded_token
    except FirebaseError as e:
        print(f"Firebase Authentication Error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception as e:
        print(f"Unexpected Token Verification Error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred during authentication.",
        )

# --- FastAPI app + CORS ---
app = FastAPI(
    title="Synthetic Project API (Firebase Firestore)",
    version="1.3.1",
    description="Protected API using Firebase ID tokens and storing projects in Firestore.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Pydantic models ---
class CreateProjectRequest(BaseModel):
    name: str
    description: Optional[str] = None

class ProjectResponse(BaseModel):
    id: str
    owner_uid: str
    name: str
    description: Optional[str] = None
    created_at: str

# --- Firestore helpers (robust: avoid composite-index queries) ---
def _firestore_client():
    initialize_firebase_admin()
    return firestore.client()

def _projects_top_collection():
    """
    Returns a reference to the top-level collection 'project_details'.
    """
    client = _firestore_client()
    return client.collection("project_details")

def list_projects_for_user(uid: str) -> List[Dict[str, Any]]:
    """
    Query 'project_details' for documents where owner_uid == uid.
    Avoid using order_by in the Firestore query to prevent composite-index requirement.
    Sort results in Python by created_at (descending).
    """
    coll_ref = _projects_top_collection()
    try:
        docs = coll_ref.where("owner_uid", "==", uid).stream()
    except Exception as e:
        # Propagate the exception after logging so endpoint returns 500 and logs the problem
        print(f"[Firestore] Error querying project_details for uid={uid}: {e}")
        raise

    projects: List[Dict[str, Any]] = []
    for d in docs:
        data = d.to_dict() or {}
        projects.append({
            "id": d.id,
            "owner_uid": data.get("owner_uid", ""),
            "name": data.get("name", ""),
            "description": data.get("description", ""),
            "created_at": data.get("created_at", ""),
        })

    # safe sort: missing created_at treated as empty string (oldest)
    def _created_key(p):
        return p.get("created_at") or ""

    projects.sort(key=_created_key, reverse=True)
    return projects

def create_project_for_user(uid: str, name: str, description: Optional[str]) -> Dict[str, Any]:
    """
    Creates a new document under 'project_details/{project_id}' with an owner_uid field.
    """
    coll_ref = _projects_top_collection()
    proj_id = str(uuid.uuid4())
    created_at = datetime.utcnow().isoformat() + "Z"
    doc_ref = coll_ref.document(proj_id)
    try:
        doc_ref.set({
            "owner_uid": uid,
            "name": name,
            "description": description or "",
            "created_at": created_at,
        })
    except Exception as e:
        print(f"[Firestore] Error creating project for uid={uid}, proj_id={proj_id}: {e}")
        raise
    return {
        "id": proj_id,
        "owner_uid": uid,
        "name": name,
        "description": description or "",
        "created_at": created_at,
    }

# --- Endpoints ---
@app.get("/")
async def root():
    return {"message": "API is running. Authentication + Firestore are available."}

@app.get("/protected_data")
async def read_protected_data(
    user_claims: Annotated[Dict[str, Any], Depends(get_current_user)],
):
    return {
        "message": f"Welcome, user {user_claims.get('email')}! Access granted.",
        "user_id": user_claims.get("uid"),
        "email": user_claims.get("email", "N/A"),
        "token_claims": user_claims,
    }

@app.get("/projects", response_model=List[ProjectResponse])
async def list_projects(
    user_claims: Annotated[Dict[str, Any], Depends(get_current_user)],
):
    """
    Returns list of projects for the authenticated user from Firestore.
    """
    uid = user_claims.get("uid")
    print(f"[INFO] GET /projects called by uid={uid}")
    if not uid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token: missing uid")
    try:
        projects = list_projects_for_user(uid)
        print(f"[INFO] Found {len(projects)} projects for uid={uid}")
        return projects
    except Exception as e:
        print(f"Error reading projects from Firestore: {e}")
        # return 500 so frontend knows an internal error occurred
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to read projects")

@app.post("/projects", status_code=status.HTTP_201_CREATED, response_model=ProjectResponse)
async def create_project(
    payload: CreateProjectRequest,
    user_claims: Annotated[Dict[str, Any], Depends(get_current_user)],
):
    """
    Creates a new project document in Firestore under 'project_details/{project_id}'.
    """
    uid = user_claims.get("uid")
    print(f"[INFO] POST /projects called by uid={uid} payload.name={payload.name!r}")
    if not uid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid token: missing uid")

    name = (payload.name or "").strip()
    if not name:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Project name is required")

    try:
        project = create_project_for_user(uid, name, payload.description)
        print(f"[INFO] Created project {project['id']} for uid={uid}")
        return project
    except Exception as e:
        print(f"Error creating project in Firestore: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to create project")
