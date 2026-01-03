# Cybersecurity Case Builder

## Overview

The Cybersecurity Case Builder is a critical feature for building structured cybersecurity cases with:
- **Structured Argumentation Engine**: Claims, evidence, and reasoning
- **Evidence Linking**: Links to work products (scans, vulnerabilities, remediations, compliance checks)
- **Multi-Supplier Case Stitching**: Combines evidence from multiple suppliers into unified cases

## Architecture

### Models

#### Case
- Represents a cybersecurity case (compliance audit, certification, legal)
- Links to a project
- Tracks status (draft, in_progress, review, approved, rejected, published)
- Supports multi-supplier evidence

#### CaseArgument
- Structured argumentation with:
  - **Claim**: The claim being made
  - **Evidence**: Supporting evidence items
  - **Reasoning**: How evidence supports the claim
  - **Assumptions**: Underlying assumptions
  - **Counter-arguments**: Addressed counter-arguments
- Hierarchical structure (parent-child relationships)
- Strength assessment (strong, moderate, weak)
- Confidence level (high, medium, low)

#### WorkProductLink
- Links work products to arguments
- Work product types:
  - `scan`: Security scan execution
  - `scan_result`: Individual scan findings
  - `vulnerability`: Identified vulnerabilities
  - `remediation`: Applied remediations
  - `compliance_check`: Compliance validation results
  - `threat_analysis`: Threat analysis results
  - `security_requirement`: Security requirements
  - `test_result`: Test results
  - `audit_log`: Audit trail entries
  - `document`: Documents

#### CaseStitch
- Links arguments from different suppliers
- Tracks consistency between supplier cases
- Identifies gaps in multi-supplier evidence

## Services

### ArgumentationEngine

Structured argumentation engine for building cybersecurity cases.

#### Key Methods

**`create_root_claim(case, claim, description, target_clause)`**
- Creates the root claim for a case
- Sets up the argumentation tree structure

**`add_evidence_argument(case, parent_argument_id, evidence_summary, work_product_links, reasoning)`**
- Adds evidence supporting a claim
- Links to work products
- Calculates argument strength and confidence

**`add_reasoning_argument(case, parent_argument_id, reasoning, assumptions, counter_arguments)`**
- Adds reasoning explaining how evidence supports a claim
- Documents assumptions and counter-arguments

**`link_work_product(case, argument_id, work_product_type, work_product_id, link_type, evidence_extract, relevance, supplier_id)`**
- Links a work product to an argument
- Extracts evidence from work product
- Tracks supplier information

**`build_argumentation_tree(case, root_claim, evidence_sources, target_clause)`**
- Builds a complete argumentation tree from evidence sources
- Automatically links work products
- Calculates argument strength

**`get_argumentation_tree(case)`**
- Returns the complete argumentation tree for a case
- Includes all arguments, evidence, and work product links

### SupplierStitcher

Multi-supplier case stitching engine.

#### Key Methods

**`stitch_supplier_cases(case, supplier_cases)`**
- Stitches multiple supplier cases into a unified case
- Creates supplier-specific arguments
- Links supplier evidence to root claim
- Checks consistency between suppliers
- Identifies gaps

**`_check_consistency(case, supplier_cases)`**
- Checks consistency between supplier cases
- Identifies conflicts
- Calculates consistency score

**`_identify_gaps(case, supplier_cases)`**
- Identifies gaps in stitched case
- Checks for missing evidence types
- Validates supplier coverage

### CaseBuilder

Main orchestration service.

#### Key Methods

**`create_case(project, title, description, case_type, target_standard, target_clause, case_scope, created_by)`**
- Creates a new cybersecurity case

**`build_case_from_compliance(project, case_title, standard, clause_id)`**
- Automatically builds a case from compliance evidence
- Collects relevant work products (vulnerabilities, scans, remediations)
- Builds argumentation tree
- Links evidence to compliance clauses

**`add_supplier_evidence(case, supplier_id, supplier_name, evidence)`**
- Adds evidence from a supplier
- Creates supplier-specific arguments
- Updates supplier evidence map

**`stitch_suppliers(case, supplier_cases)`**
- Stitches multiple supplier cases together
- Checks consistency
- Identifies gaps

**`link_work_product_to_case(case, work_product_type, work_product_id, argument_id, link_type, evidence_extract, relevance, supplier_id)`**
- Links a work product to a case argument
- Updates case work products list

**`get_case_structure(case)`**
- Returns complete case structure including:
  - Argumentation tree
  - Supplier information
  - Work products
  - Stitches

**`export_case(case, format)`**
- Exports case in specified format (json, structured)
- Structured format includes executive summary

## API Endpoints

### Create Case
```
POST /api/v1/cases
```
Creates a new cybersecurity case.

**Request Body:**
```json
{
  "project_id": "uuid",
  "title": "Case Title",
  "description": "Case Description",
  "case_type": "compliance_audit",
  "target_standard": "ISO/SAE 21434",
  "target_clause": "8.4.1",
  "case_scope": "Scope description"
}
```

### Build Case from Compliance
```
POST /api/v1/cases/from-compliance
```
Automatically builds a case from compliance evidence.

**Query Parameters:**
- `project_id`: Project UUID
- `case_title`: Case title
- `standard`: Compliance standard (e.g., "ISO/SAE 21434")
- `clause_id`: Optional clause ID

### List Cases
```
GET /api/v1/cases
```
Lists all cases, optionally filtered by project or status.

**Query Parameters:**
- `project_id`: Optional project UUID
- `status`: Optional status filter

### Get Case
```
GET /api/v1/cases/{case_id}
```
Gets a case with full structure including argumentation tree.

### Link Work Product
```
POST /api/v1/cases/{case_id}/link-work-product
```
Links a work product to a case argument.

**Request Body:**
```json
{
  "work_product_type": "vulnerability",
  "work_product_id": "uuid",
  "argument_id": "optional-argument-id",
  "link_type": "supports",
  "evidence_extract": "Evidence text",
  "relevance": "high",
  "supplier_id": "optional-supplier-id"
}
```

### Add Supplier Evidence
```
POST /api/v1/cases/{case_id}/add-supplier-evidence
```
Adds evidence from a supplier to the case.

**Request Body:**
```json
{
  "supplier_id": "supplier-1",
  "supplier_name": "Supplier Name",
  "evidence": [
    {
      "work_product_type": "scan",
      "work_product_id": "uuid",
      "evidence_extract": "Evidence text",
      "relevance": "high"
    }
  ]
}
```

### Stitch Suppliers
```
POST /api/v1/cases/{case_id}/stitch-suppliers
```
Stitches multiple supplier cases together.

**Request Body:**
```json
{
  "supplier_cases": [
    {
      "supplier_id": "supplier-1",
      "supplier_name": "Supplier 1",
      "arguments": [],
      "evidence": [...]
    },
    {
      "supplier_id": "supplier-2",
      "supplier_name": "Supplier 2",
      "arguments": [],
      "evidence": [...]
    }
  ]
}
```

### Export Case
```
GET /api/v1/cases/{case_id}/export?format=json
```
Exports a case in specified format.

**Query Parameters:**
- `format`: Export format (`json` or `structured`)

### Update Case Status
```
PATCH /api/v1/cases/{case_id}/status?new_status=approved
```
Updates case status.

**Query Parameters:**
- `new_status`: New status (draft, in_progress, review, approved, rejected, published)

## Usage Examples

### Example 1: Build Case from Compliance Evidence

```python
from app.services.case.case_builder import CaseBuilder

case_builder = CaseBuilder(db)

# Build case automatically from compliance evidence
case = case_builder.build_case_from_compliance(
    project=project,
    case_title="ISO 21434 Compliance Case",
    standard="ISO/SAE 21434",
    clause_id="8.4.1"
)

# Get case structure
case_structure = case_builder.get_case_structure(case)
print(f"Case has {case_structure['argumentation_tree']['evidence_count']} evidence items")
```

### Example 2: Manual Case Building

```python
# Create case
case = case_builder.create_case(
    project=project,
    title="Security Certification Case",
    description="Case for security certification",
    case_type="certification",
    target_standard="ISO/SAE 21434"
)

# Link work products
case_builder.link_work_product_to_case(
    case=case,
    work_product_type="scan",
    work_product_id=scan.id,
    link_type="supports",
    relevance="high"
)

case_builder.link_work_product_to_case(
    case=case,
    work_product_type="remediation",
    work_product_id=remediation.id,
    link_type="supports",
    relevance="high"
)
```

### Example 3: Multi-Supplier Case Stitching

```python
# Add supplier evidence
case_builder.add_supplier_evidence(
    case=case,
    supplier_id="supplier-1",
    supplier_name="ECU Supplier A",
    evidence=[
        {
            "work_product_type": "scan",
            "work_product_id": str(scan1.id),
            "evidence_extract": "Security scan completed",
            "relevance": "high"
        }
    ]
)

case_builder.add_supplier_evidence(
    case=case,
    supplier_id="supplier-2",
    supplier_name="Software Supplier B",
    evidence=[
        {
            "work_product_type": "compliance_check",
            "work_product_id": str(compliance_check.id),
            "evidence_extract": "Compliance check passed",
            "relevance": "high"
        }
    ]
)

# Stitch suppliers together
result = case_builder.stitch_suppliers(
    case=case,
    supplier_cases=[
        {
            "supplier_id": "supplier-1",
            "supplier_name": "ECU Supplier A",
            "arguments": [],
            "evidence": [...]
        },
        {
            "supplier_id": "supplier-2",
            "supplier_name": "Software Supplier B",
            "arguments": [],
            "evidence": [...]
        }
    ]
)

print(f"Consistency check: {result['consistency_check']['consistent']}")
print(f"Gaps identified: {len(result['gaps'])}")
```

## Argument Strength Calculation

Argument strength is calculated based on:
- Number of evidence items
- Number of work products linked
- Relevance of evidence (high, medium, low)
- Child argument strength (for hierarchical arguments)

**Strength Levels:**
- **Strong**: 5+ evidence items, 3+ high relevance items
- **Moderate**: 2+ evidence items, 1+ high relevance items
- **Weak**: Less than moderate threshold

## Confidence Level Calculation

Confidence level is calculated based on:
- Percentage of high relevance evidence
- Consistency of evidence
- Quality of work products

**Confidence Levels:**
- **High**: 70%+ high relevance evidence
- **Medium**: 40-70% high relevance evidence
- **Low**: Less than 40% high relevance evidence

## Multi-Supplier Stitching

The stitching engine:
1. Creates supplier-specific arguments
2. Links supplier evidence to root claim
3. Identifies complementary evidence between suppliers
4. Checks for conflicts and inconsistencies
5. Identifies gaps in coverage
6. Calculates consistency scores

## Integration with Compliance Engine

The case builder integrates with the compliance engine to:
- Automatically collect evidence for compliance clauses
- Map work products to compliance requirements
- Build cases from compliance check results
- Link evidence to specific clauses

## Best Practices

1. **Start with Root Claim**: Always create a clear root claim
2. **Link Relevant Evidence**: Only link high-relevance work products
3. **Document Reasoning**: Add reasoning arguments explaining how evidence supports claims
4. **Check Consistency**: Use consistency checks when stitching suppliers
5. **Identify Gaps**: Review identified gaps and address them
6. **Update Status**: Progress cases through status workflow (draft → review → approved)

## Future Enhancements

- PDF export for cases
- Visual argumentation tree diagrams
- Automated evidence collection from scans
- Integration with threat modeling
- Case templates for common scenarios
- Evidence validation rules
- Case comparison and versioning

