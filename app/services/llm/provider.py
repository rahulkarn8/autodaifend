"""LLM provider abstraction layer."""
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List
import os
import json


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""
    
    @abstractmethod
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 2000,
        **kwargs
    ) -> str:
        """Generate text from prompt."""
        pass
    
    @abstractmethod
    def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        **kwargs
    ) -> Dict[str, Any]:
        """Generate structured JSON output."""
        pass


class OpenAIProvider(LLMProvider):
    """OpenAI API provider."""
    
    def __init__(self, api_key: Optional[str] = None, model: str = "gpt-4-turbo-preview"):
        try:
            import openai
            self.client = openai.OpenAI(api_key=api_key or os.getenv("OPENAI_API_KEY"))
            self.model = model
        except ImportError:
            raise ImportError("openai package not installed. Install with: pip install openai")
    
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 2000,
        **kwargs
    ) -> str:
        """Generate text using OpenAI API."""
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})
        
        response = self.client.chat.completions.create(
            model=self.model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            **kwargs
        )
        
        return response.choices[0].message.content
    
    def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        **kwargs
    ) -> Dict[str, Any]:
        """Generate structured JSON output."""
        import json
        
        # Add schema instruction to prompt
        schema_prompt = f"\n\nRespond with valid JSON matching this schema:\n{json.dumps(schema, indent=2)}"
        full_prompt = prompt + schema_prompt
        
        response = self.generate(
            prompt=full_prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            **kwargs
        )
        
        # Try to extract JSON from response
        try:
            # Look for JSON code blocks
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0].strip()
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0].strip()
            else:
                json_str = response.strip()
            
            return json.loads(json_str)
        except json.JSONDecodeError:
            # Fallback: try to parse as-is
            try:
                return json.loads(response)
            except:
                return {"error": "Failed to parse JSON", "raw_response": response}


class AnthropicProvider(LLMProvider):
    """Anthropic Claude API provider."""
    
    def __init__(self, api_key: Optional[str] = None, model: str = "claude-3-opus-20240229"):
        try:
            import anthropic
            self.client = anthropic.Anthropic(api_key=api_key or os.getenv("ANTHROPIC_API_KEY"))
            self.model = model
        except ImportError:
            raise ImportError("anthropic package not installed. Install with: pip install anthropic")
    
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 2000,
        **kwargs
    ) -> str:
        """Generate text using Anthropic API."""
        response = self.client.messages.create(
            model=self.model,
            max_tokens=max_tokens,
            temperature=temperature,
            system=system_prompt or "",
            messages=[{"role": "user", "content": prompt}],
            **kwargs
        )
        
        return response.content[0].text
    
    def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        **kwargs
    ) -> Dict[str, Any]:
        """Generate structured JSON output."""
        import json
        
        schema_prompt = f"\n\nRespond with valid JSON matching this schema:\n{json.dumps(schema, indent=2)}"
        full_prompt = prompt + schema_prompt
        
        response = self.generate(
            prompt=full_prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            **kwargs
        )
        
        try:
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0].strip()
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0].strip()
            else:
                json_str = response.strip()
            
            return json.loads(json_str)
        except json.JSONDecodeError:
            try:
                return json.loads(response)
            except:
                return {"error": "Failed to parse JSON", "raw_response": response}


class LocalLLMProvider(LLMProvider):
    """Local LLM provider using transformers (Hugging Face models)."""
    
    def __init__(self, model_name: str = "microsoft/CodeBERT-base", device: str = "cpu"):
        try:
            from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline
            import torch
            
            self.device = device if torch.cuda.is_available() else "cpu"
            self.model_name = model_name
            
            # Use pipeline for easier text generation
            self.pipeline = pipeline(
                "text-generation",
                model=model_name,
                tokenizer=model_name,
                device=0 if self.device == "cuda" else -1,
                return_full_text=False
            )
        except ImportError:
            raise ImportError("transformers package not installed. Install with: pip install transformers torch")
    
    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: int = 2000,
        **kwargs
    ) -> str:
        """Generate text using local model."""
        full_prompt = prompt
        if system_prompt:
            full_prompt = f"{system_prompt}\n\n{prompt}"
        
        result = self.pipeline(
            full_prompt,
            max_length=len(full_prompt.split()) + max_tokens,
            temperature=temperature,
            do_sample=True,
            pad_token_id=self.pipeline.tokenizer.eos_token_id,
            **kwargs
        )
        
        return result[0]["generated_text"]
    
    def generate_structured(
        self,
        prompt: str,
        schema: Dict[str, Any],
        system_prompt: Optional[str] = None,
        temperature: float = 0.3,
        **kwargs
    ) -> Dict[str, Any]:
        """Generate structured JSON output."""
        import json
        
        schema_prompt = f"\n\nRespond with valid JSON matching this schema:\n{json.dumps(schema, indent=2)}"
        full_prompt = prompt + schema_prompt
        
        response = self.generate(
            prompt=full_prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            **kwargs
        )
        
        try:
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0].strip()
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0].strip()
            else:
                json_str = response.strip()
            
            return json.loads(json_str)
        except json.JSONDecodeError:
            try:
                return json.loads(response)
            except:
                return {"error": "Failed to parse JSON", "raw_response": response}


def get_llm_provider(provider_name: Optional[str] = None) -> Optional[LLMProvider]:
    """Factory function to get LLM provider. Returns None if provider is not available."""
    provider_name = provider_name or os.getenv("LLM_PROVIDER", "openai").lower()
    
    try:
        if provider_name == "openai":
            return OpenAIProvider()
        elif provider_name == "anthropic":
            return AnthropicProvider()
        elif provider_name == "local":
            model_name = os.getenv("LOCAL_LLM_MODEL", "microsoft/CodeBERT-base")
            return LocalLLMProvider(model_name=model_name)
        else:
            # Default to OpenAI
            return OpenAIProvider()
    except ImportError as e:
        # If LLM provider is not available, return None
        # This allows the system to work without LLM dependencies
        return None
    except Exception as e:
        # If there's any other error (e.g., missing API key), return None
        return None

