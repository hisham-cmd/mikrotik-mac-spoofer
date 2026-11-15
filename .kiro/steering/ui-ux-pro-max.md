---
inclusion: auto
name: UI/UX Pro Max
description: معايير تصميم واجهات احترافية مع نظام ألوان متقدم وحركات دقيقة
---

# UI/UX Pro Max Standards

## المبادئ الأساسية
- جماليات غنية وعصرية
- أوضاع داكنة/فاتحة
- لوحات ألوان احترافية
- حركات دقيقة وسلسة
- خطوط عصرية
- استجابة كاملة عبر جميع الأجهزة

## نظام الألوان

### الوضع الداكن
```css
--bg-primary: #0d1117;
--bg-secondary: #161b22;
--bg-tertiary: #21262d;
--text-primary: #f0f6fc;
--text-secondary: #8b949e;
--accent: #58a6ff;
--accent-hover: #79b8ff;
--border: #30363d;
```

### الوضع الفاتح
```css
--bg-primary: #ffffff;
--bg-secondary: #f6f8fa;
--bg-tertiary: #eaeef2;
--text-primary: #24292f;
--text-secondary: #57606a;
--accent: #0969da;
--accent-hover: #0550ae;
--border: #d0d7de;
```

## الحركات الدقيقة
```css
/* انتقالات سلسة */
transition: all 0.2s ease-in-out;

/* تأثيرات التحويم */
transform: translateY(-2px);
box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);

/* تأثيرات التركيز */
outline: 2px solid var(--accent);
outline-offset: 2px;
```

## الخطوط
```css
font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
font-feature-settings: 'cv02', 'cv03', 'cv04', 'cv11';
```

## التطبيق
1. تطبيق نظام الألوان المتسق
2. إضافة حركات دقيقة للتفاعلات
3. ضمان الوصولية (WCAG 2.1 AA)
4. اختبار على مختلف الأجهزة
