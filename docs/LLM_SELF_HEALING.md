# LLM Self-Healing Agent Documentation

## Overview

The LLM Self-Healing Agent uses Large Language Models to intelligently analyze vulnerabilities, generate secure code fixes, and provide comprehensive remediation plans with explainable reasoning.

## Features

- ✅ **Intelligent Vulnerability Analysis**: LLM-powered root cause analysis and impact assessment
- ✅ **Context-Aware Code Fixes**: Generates fixes with full code context understanding
- ✅ **Multi-Provider Support**: OpenAI, Anthropic Claude, and local models
- ✅ **Explainable AI**: Provides reasoning and explanations for all fixes
- ✅ **Automotive-Specific**: Specialized prompts for AUTOSAR, ROS2, and compliance
- ✅ **Safety Validation**: Includes confidence scores and security improvement tracking
- ✅ **Comprehensive Remediation Plans**: Step-by-step remediation with testing strategies

## Architecture

```
┌─────────────────────────────────────┐
│   LLM Self-Healing Agent            │
├─────────────────────────────────────┤
│  • Vulnerability Analysis           │
│  • Code Fix Generation              │
│  • Remediation Planning             │
│  • Explanation Generation            │
└──────────────┬──────────────────────┘
               │
       ┌───────┴────────┐
       │                │
┌──────▼──────┐  ┌──────▼──────┐
│ LLM Provider│  │ Remediation │
│  Abstraction│  │   Engine    │
└──────┬──────┘  └──────┬──────┘
       │                │
┌──────▼──────┐  ┌──────▼──────┐
│ OpenAI      │  │ Code Fix    │
│ Anthropic   │  │ Generator   │
│ Local Model │  │ Regression  │
└─────────────┘  │ Scanner     │
                 └─────────────┘
```

## LLM Providers

### OpenAI (Default)

```python
# Set environment variable
export OPENAI_API_KEY="your-api-key"
export LLM_PROVIDER="openai"
```

**Models:**
- `gpt-4-turbo-preview` (default)
- `gpt-4`
- `gpt-3.5-turbo`

### Anthropic Claude

```python
# Set environment variable
export ANTHROPIC_API_KEY="your-api-key"
export LLM_PROVIDER="anthropic"
```

**Models:**
- `claude-3-opus-20240229` (default)
- `claude-3-sonnet-20240229`
- `claude-3-haiku-20240307`

### Local Models (Transformers)

```python
# Set environment variable
export LLM_PROVIDER="local"
export LOCAL_LLM_MODEL="microsoft/CodeBERT-base"
```

**Recommended Models:**
- `microsoft/CodeBERT-base` - Code understanding
- `Salesforce/codegen-350M-mono` - Code generation
- `bigcode/starcoder` - Large code model

## Usage

### 1. Analyze Vulnerability

```bash
curl -X POST "http://localhost:8000/api/v1/remediations/llm/analyze/{vulnerability_id}" \
  -H "Authorization: Bearer $TOKEN"
```

**Response:**
```json
{
  "vulnerability_id": "uuid",
  "analysis": "Detailed analysis text...",
  "root_cause": "Root cause explanation...",
  "attack_scenario": "Automotive attack scenario...",
  "impact": "Impact assessment...",
  "compliance_implications": [
    "ISO 21434 Clause 6.4.2.1",
    "UNECE R155 CSMS.2.1"
  ],
  "remediation_approach": "Recommended approach..."
}
```

### 2. Generate Code Fix

```bash
curl -X POST "http://localhost:8000/api/v1/remediations/llm/generate-fix/{vulnerability_id}" \
  -H "Authorization: Bearer $TOKEN"
```

**Response:**
```json
{
  "vulnerability_id": "uuid",
  "original_code": "strcpy(buffer, input);",
  "fixed_code": "strncpy_s(buffer, sizeof(buffer), input, _TRUNCATE);",
  "explanation": "Replaced unsafe strcpy with bounded strncpy_s...",
  "reasoning": "The fix uses AUTOSAR Safe C Library functions...",
  "security_improvements": [
    "Prevents buffer overflow",
    "Validates input size",
    "Uses secure memory functions"
  ],
  "compliance_notes": [
    "Complies with ISO 21434 6.4.2.1",
    "Meets UNECE R155 CSMS.2.2"
  ],
  "confidence_score": 0.95
}
```

### 3. Generate Remediation Plan

```bash
curl -X POST "http://localhost:8000/api/v1/remediations/llm/remediation-plan/{vulnerability_id}" \
  -H "Authorization: Bearer $TOKEN"
```

**Response:**
```json
{
  "vulnerability_id": "uuid",
  "analysis": {...},
  "code_fix": {...},
  "testing_strategy": {
    "strategy": "Testing approach...",
    "regression_tests": [...],
    "security_tests": [...]
  },
  "remediation_steps": [
    {
      "step": 1,
      "action": "Review vulnerability analysis",
      "description": "..."
    },
    ...
  ],
  "estimated_time": "1-2 hours",
  "priority": "high"
}
```

### 4. Explain Remediation

```bash
curl -X GET "http://localhost:8000/api/v1/remediations/llm/explain/{remediation_id}" \
  -H "Authorization: Bearer $TOKEN"
```

## Integration with Remediation Engine

The LLM agent is automatically integrated with the Self-Healing Engine:

```python
# LLM is used by default when generating remediations
engine = SelfHealingEngine(db, use_llm=True)
remediation = engine.generate_remediation(vulnerability)

# Check if LLM was used
if remediation.remediation_metadata.get("generated_by") == "LLMSelfHealingAgent":
    print("LLM-generated fix")
    print(remediation.remediation_metadata.get("explanation"))
```

## System Prompt

The agent uses a specialized system prompt for automotive cybersecurity:

```
You are an expert automotive cybersecurity engineer specializing in:
- AUTOSAR Classic and Adaptive platforms
- ROS2 security
- ISO/SAE 21434 compliance
- UNECE R155/R156 regulations
- Secure coding practices for embedded systems
- Memory safety and secure communication

Your task is to analyze vulnerabilities and generate secure code fixes that:
1. Eliminate security vulnerabilities
2. Maintain functionality
3. Follow automotive security best practices
4. Ensure compliance with ISO 21434 and UNECE R155
5. Use safe alternatives (e.g., bounded functions, input validation)
```

## Code Fix Generation Process

1. **Context Collection**
   - Read vulnerability details
   - Get scan result metadata
   - Extract surrounding code context (10 lines before/after)

2. **LLM Analysis**
   - Analyze root cause
   - Understand attack vectors
   - Assess compliance impact

3. **Fix Generation**
   - Generate secure code fix
   - Provide explanation
   - List security improvements
   - Note compliance benefits

4. **Validation**
   - Confidence scoring
   - Safety checks
   - Regression test planning

## Example: Buffer Overflow Fix

**Original Code:**
```c
void process_input(char* input) {
    char buffer[64];
    strcpy(buffer, input);  // Vulnerable
    // ...
}
```

**LLM-Generated Fix:**
```c
void process_input(char* input) {
    char buffer[64];
    if (input == NULL) {
        return;  // Input validation
    }
    size_t input_len = strnlen(input, sizeof(buffer) - 1);
    if (input_len >= sizeof(buffer)) {
        // Handle overflow case
        return;
    }
    strncpy_s(buffer, sizeof(buffer), input, _TRUNCATE);  // Safe copy
    buffer[sizeof(buffer) - 1] = '\0';  // Ensure null termination
    // ...
}
```

**Explanation:**
- Added input validation (NULL check)
- Used bounded `strncpy_s` instead of `strcpy`
- Added size validation before copy
- Ensured null termination
- Complies with ISO 21434 6.4.2.1 (Memory safety)

## Configuration

### Environment Variables

```bash
# LLM Provider Selection
LLM_PROVIDER=openai  # openai, anthropic, local
LLM_ENABLED=true

# OpenAI Configuration
OPENAI_API_KEY=sk-...

# Anthropic Configuration
ANTHROPIC_API_KEY=sk-ant-...

# Local Model Configuration
LOCAL_LLM_MODEL=microsoft/CodeBERT-base
```

### Application Settings

```python
# app/core/config.py
LLM_PROVIDER: str = "openai"
LLM_ENABLED: bool = True
OPENAI_API_KEY: Optional[str] = None
ANTHROPIC_API_KEY: Optional[str] = None
LOCAL_LLM_MODEL: str = "microsoft/CodeBERT-base"
```

## Best Practices

1. **API Key Security**
   - Store API keys in environment variables
   - Never commit keys to version control
   - Use secrets management for production

2. **Cost Management**
   - Use local models for development
   - Cache analysis results when possible
   - Set token limits appropriately

3. **Quality Assurance**
   - Review all LLM-generated fixes
   - Run regression tests
   - Verify compliance implications

4. **Error Handling**
   - Agent falls back to rule-based fixes if LLM fails
   - Check confidence scores
   - Validate fixes with regression scanner

## Troubleshooting

### LLM Provider Not Available

```python
# Check if provider is installed
try:
    from app.services.llm.provider import get_llm_provider
    provider = get_llm_provider()
except ImportError as e:
    print(f"Install required package: {e}")
```

### API Key Issues

```bash
# Verify API key is set
echo $OPENAI_API_KEY
echo $ANTHROPIC_API_KEY

# Test provider
python -c "from app.services.llm.provider import get_llm_provider; p = get_llm_provider(); print(p.generate('test'))"
```

### Local Model Loading

```python
# For local models, ensure transformers and torch are installed
pip install transformers torch

# For GPU support
pip install torch --index-url https://download.pytorch.org/whl/cu118
```

## Performance Considerations

- **OpenAI/Anthropic**: Fast, high quality, requires API key
- **Local Models**: No API costs, slower, requires GPU for best performance
- **Caching**: Consider caching analysis results for repeated queries
- **Token Limits**: Adjust `max_tokens` based on complexity

## Security Considerations

1. **Input Sanitization**: All code inputs are sanitized before sending to LLM
2. **Output Validation**: Generated code is validated before application
3. **Confidence Thresholds**: Low confidence fixes require manual review
4. **Audit Trail**: All LLM interactions are logged for compliance

## Future Enhancements

- [ ] Fine-tuned models for automotive security
- [ ] Multi-model ensemble for higher accuracy
- [ ] Real-time code fix suggestions in IDE
- [ ] Automated fix verification with test generation
- [ ] Integration with CI/CD pipelines

