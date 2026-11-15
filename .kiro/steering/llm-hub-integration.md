---
inclusion: always
name: LLM Hub Integration
description: توجيه استخدام LLM Hub كبوابة موحّدة لجميع مزوّدي LLM
---

# LLM Hub Integration

## الهدف
استخدام LLM Hub كبوابة موحّدة للوصول إلى 27+ مزوّد LLM من نقطة واحدة.

## نقاط الاتصال

| البروتوكول | Endpoint |
|------------|----------|
| OpenAI Chat | `http://127.0.0.1:4000/v1/chat/completions` |
| Anthropic Messages | `http://127.0.0.1:4000/v1/messages` |
| OpenAI Embeddings | `http://127.0.0.1:4000/v1/embeddings` |
| MCP | `http://127.0.0.1:4000/mcp` |

## المفتاح الموحّد
```
Bearer kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e
```

## استراتيجية التوجيه
- `auto` - اختيار تلقائي
- `auto:fast` - أسرع نموذج
- `auto:smart` - أعلى جودة
- `auto:code` - مهام البرمجة

## المزوّدون المفعّلون
1. **ngrok-custom** (uncensored:32k)
2. **opencode-zen** (43+ نموذج)
3. **gemini** (سياق طويل)
4. **openrouter** (كتالوج واسع)
5. **mistral** (codestral, devstral)
6. **groq** (سريع جداً)
7. **nvidia** (NIM)
8. **huggingface**

## الاستخدام في الكود

```javascript
// OpenAI SDK
const client = new OpenAI({
  baseURL: 'http://127.0.0.1:4000/v1',
  apiKey: 'kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e'
});

// Anthropic SDK
const client = new Anthropic({
  baseURL: 'http://127.0.0.1:4000',
  apiKey: 'kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e'
});
```

## المراجع
#[[file:C:/LLM-Hub/README.md]]
