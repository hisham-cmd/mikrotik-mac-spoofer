# إعداد MCP لـ Kiro Desktop

## الخطوة 1: فتح إعدادات MCP

1. افتح **Command Palette** (`Ctrl+Shift+P` أو `F1`)
2. ابحث عن **"MCP"**
3. اختر **"Edit MCP Configuration"**

## الخطوة 2: إضافة الخوادم

أضف التالي إلى ملف `mcp.json`:

```json
{
  "mcpServers": {
    "Neon": {
      "url": "https://mcp.neon.tech/mcp"
    },
    "llm-hub": {
      "url": "http://127.0.0.1:4000/mcp",
      "headers": {
        "Authorization": "Bearer kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e"
      },
      "description": "LLM Hub Gateway - 27 مزوّد LLM موحّد"
    },
    "graphify": {
      "command": "npx",
      "args": ["-y", "@graphify/mcp@latest"],
      "disabled": false,
      "description": "Graphify Knowledge Graph - استخراج الرسوم البيانية المعرفية"
    }
  }
}
```

## الخطوة 3: إعادة تشغيل Kiro

أعد تشغيل Kiro Desktop لتطبيق التغييرات.

---

## معلومات LLM Hub

- **العنوان**: http://127.0.0.1:4000
- **API Endpoint**: http://127.0.0.1:4000/v1
- **MCP Endpoint**: http://127.0.0.1:4000/mcp
- **مفتاح Gateway**: `kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e`

### المزوّدات المتاحة (27):
- Groq (سريع)
- Cerebras (سريع)
- Gemini (سياق طويل 1M)
- OpenRouter (كتالوج واسع)
- Mistral (كود)
- NVIDIA NIM
- HuggingFace
- والمزيد...

---

## مهارة Graphify

Graphify يوفر:
- استخراج الرسوم البيانية المعرفية من الكود
- تحليل التبعيات
- هندسة المشاريع
- تحسين جودة التنفيذ

المصدر: https://github.com/Graphify-Labs/graphify
