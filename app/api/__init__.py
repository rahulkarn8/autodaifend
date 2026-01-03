"""API routes."""
from fastapi import APIRouter
from app.api import projects, scans, vulnerabilities, compliance, threats, remediations, reports, auth, audit, cases, plans, quantum_crypto, users, documents, explanations

router = APIRouter()

# Include all route modules
router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
router.include_router(users.router, prefix="/users", tags=["User Management"])
router.include_router(projects.router, prefix="/projects", tags=["Projects"])
router.include_router(scans.router, prefix="/scans", tags=["Scans"])
router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["Vulnerabilities"])
router.include_router(compliance.router, prefix="/compliance", tags=["Compliance"])
router.include_router(threats.router, prefix="/threats", tags=["Threats"])
router.include_router(remediations.router, prefix="/remediations", tags=["Remediations"])
router.include_router(reports.router, prefix="/reports", tags=["Reports"])
router.include_router(audit.router, prefix="/audit", tags=["Audit"])
router.include_router(cases.router, tags=["Cases"])
router.include_router(plans.router, tags=["Plans"])
router.include_router(quantum_crypto.router, prefix="/quantum-crypto", tags=["Quantum Crypto"])
router.include_router(documents.router, prefix="/documents", tags=["Document Management"])
router.include_router(explanations.router, tags=["Explanations"])

