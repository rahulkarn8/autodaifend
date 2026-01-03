# User Management Module

## Overview
Complete user management system with role-based access control (RBAC) for automotive cybersecurity platform.

## Features

### Backend API (`/api/v1/users`)
- **GET /users** - List all users (Admin only)
- **GET /users/{id}** - Get user details (Admin only)
- **PUT /users/{id}** - Update user (Admin only)
- **DELETE /users/{id}** - Delete user (Admin only)
- **GET /users/roles/available** - Get available roles (Admin only)

### Frontend
- **User Management Page** (`/users`) - Full CRUD interface
- **Role Assignment** - Multi-select with descriptions
- **User Status** - Activate/Deactivate users
- **Admin-Only Access** - Menu item only visible to admins

## Automotive Cybersecurity Roles

### Administrative
1. **ADMIN** - Full system access, user management

### Security Analysis
2. **SECURITY_ANALYST** - Security analysis, vulnerability assessment
3. **TARA_ANALYST** - Threat Analysis and Risk Assessment specialist
4. **PENETRATION_TESTER** - Security testing and penetration testing

### Compliance & Audit
5. **AUDITOR** - Compliance auditing, report generation
6. **COMPLIANCE_OFFICER** - ISO 21434, UNECE R155 compliance management

### Engineering
7. **REMEDIATION_ENGINEER** - Code fixes, remediation implementation
8. **SECURITY_ARCHITECT** - Security design and architecture

### Management
9. **PROJECT_MANAGER** - Project oversight, read access with project management
10. **VIEWER** - Read-only access to reports and dashboards

## Role Permissions

### Threats API
- ADMIN, SECURITY_ANALYST, **TARA_ANALYST**

### Compliance API
- ADMIN, SECURITY_ANALYST, AUDITOR, **COMPLIANCE_OFFICER**

### Remediations API
- ADMIN, SECURITY_ANALYST, **REMEDIATION_ENGINEER**

### Projects API
- ADMIN, SECURITY_ANALYST, **PROJECT_MANAGER**

## Usage

1. **Access User Management**: Navigate to "User Management" in the sidebar (Admin only)
2. **Create User**: Click "Create User" button
3. **Assign Roles**: Select one or more roles from the dropdown
4. **Edit User**: Click edit icon to update user details or roles
5. **Delete User**: Click delete icon (cannot delete your own account)

## Security Features
- Password hashing with bcrypt
- JWT token-based authentication
- Role-based access control
- Admin cannot deactivate/delete themselves
- Email uniqueness validation
