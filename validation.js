/* SPDX-License-Identifier: GPL-3.0-only */
(function (root) {
  'use strict';

  const MAX_TASKS = 64;
  const MAX_BODY_BYTES = 240;
  const MAX_TEXT_BYTES = 128 * 1024;
  const encoder = new TextEncoder();
  const byteLength = value => encoder.encode(value).length;
  const normalizeText = text => text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');

  function validDate(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const [year, month, day] = value.split('-').map(Number);
    if (year < 1 || month < 1 || month > 12 || day < 1) return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return day <= days[month - 1];
  }

  // todo.txt permits unstructured prose. Recognizable structural markers must be valid.
  // A leading ASCII-letter parenthesized marker denotes priority; dates in prefixes
  // and the known due:/pri: fields are verified. Unknown key:value fields are preserved.
  function parseTask(line) {
    let body = line, completed = false, priority = false;
    const errors = [];
    if (/^\s+(?:x(?:\s|$)|\([A-Za-z]+\)|\d{4}-\d{1,2}-\d{1,2})/.test(body)) {
      errors.push('完成标记、优先级和前置日期必须从行首开始');
      body = body.trimStart();
    }
    if (body === 'x' || /^x\t/.test(body)) {
      errors.push('完成标记必须是小写 x 后接空格及任务内容');
      body = body.slice(1).trimStart();completed = true;
    } else if (body.startsWith('x ')) {
      completed = true;body = body.slice(2);
    } else if (/^X\s+(?:\d{4}-\d{1,2}-\d{1,2}|\([A-Za-z]+\))/.test(body)) {
      errors.push('完成标记必须使用小写 x');
      completed = true;body = body.slice(2);
    }

    function takePriority() {
      const valid = body.match(/^\(([A-Z])\) /);
      if (valid) {
        if (priority) errors.push('一项任务只能有一个前置优先级');
        priority = true;body = body.slice(valid[0].length);
        return;
      }
      const likePriority = body.match(/^\([A-Za-z]+\)(?:\s+|$|(?=\S))/);
      if (likePriority) {
        errors.push('优先级格式应为 (A) 至 (Z)，并在括号后使用空格');
        body = body.slice(likePriority[0].length);
      }
    }

    function takeDate() {
      const token = body.match(/^\S+/)?.[0] || '';
      if (!/^\d{4}-\d{1,2}-\d{1,2}/.test(token)) return false;
      if (!validDate(token)) errors.push(`日期「${token}」无效，应为有效的 YYYY-MM-DD 日期`);
      body = body.slice(token.length).replace(/^ /, '');
      return true;
    }

    takePriority();
    if (completed) takeDate();
    takeDate();
    if (completed && !priority) takePriority();
    if (!body.trim()) errors.push('任务内容不能为空');

    const tokens = body.split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      if (token.startsWith('due:') && !validDate(token.slice(4))) errors.push(`截止日期「${token}」无效，应为 due:YYYY-MM-DD`);
      if (token.startsWith('pri:') && !/^pri:[A-Z]$/.test(token)) errors.push(`优先级「${token}」无效，应为 pri:A 至 pri:Z`);
    }
    let description = '', previousEnd = 0;
    for (const entry of body.matchAll(/\S+/g)) {
      const token = entry[0];
      if (/^[+@]\S+$/.test(token) || /^[^\s:]+:\S+$/.test(token)) continue;
      if (description) {
        const gap = body.slice(previousEnd, entry.index);
        description += gap.trim() ? ' ' : gap;
      }
      description += token;previousEnd = entry.index + token.length;
    }
    return { description, errors };
  }

  const taskDescription = line => parseTask(line).description;

  function error(message, line = null, issues = [{ message, line }]) {
    return { ok: false, message, line, issues };
  }

  function validateText(value, { enforceLimits = true } = {}) {
    if (typeof value !== 'string') return error('清单必须是文本');
    if (typeof value.isWellFormed === 'function' && !value.isWellFormed()) return error('文本含有无效的 Unicode 字符');
    const text = normalizeText(value);
    if (enforceLimits && byteLength(text) > MAX_TEXT_BYTES) return error('TXT 文件不得超过 128 KiB');
    let count = 0;
    const issues = [];
    const lines = text.split('\n');
    const addIssue = (line, message) => { if (issues.length < 128) issues.push({ line, message }); };
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u2028\u2029]/.test(line)) addIssue(index + 1, '文本含有非法控制字符');
      if (!line.trim()) continue;
      count++;
      if (enforceLimits && count > MAX_TASKS) { addIssue(index + 1, `每份清单最多 ${MAX_TASKS} 项任务`); continue; }
      const parsed = parseTask(line);
      for (const message of parsed.errors) addIssue(index + 1, message);
      const size = byteLength(parsed.description);
      if (enforceLimits && size > MAX_BODY_BYTES) addIssue(index + 1, `任务正文为 ${size} 字节，最多 ${MAX_BODY_BYTES} 字节`);
    }
    if (issues.length) {
      const first = issues[0];
      return error(first.line?`第 ${first.line} 行：${first.message}`:first.message, first.line, issues);
    }
    return { ok: true, text, count, issues: [] };
  }

  function validateTemplates(templates, validateContents = true) {
    if (!Array.isArray(templates)) return error('模板格式无效');
    const validated = [], ids = new Set();
    for (const item of templates) {
      if (!item || typeof item.id !== 'string' || !/^[A-Za-z0-9_-]{1,80}$/.test(item.id) || ids.has(item.id)) return error('模板标识无效');
      if (typeof item.name !== 'string' || !item.name.trim() || item.name.length > 80 || /[\u0000-\u001F\u007F]/.test(item.name)) return error('模板名称应为 1–80 个字符');
      if (typeof item.text !== 'string') return error('模板内容必须是文本');
      if (validateContents) {
        const result = validateText(item.text);
        if (!result.ok) return error(`模板「${item.name}」：${result.message}`, result.line, result.issues);
      }
      ids.add(item.id);
      validated.push({ id: item.id, name: item.name.trim(), text: normalizeText(item.text) });
    }
    return { ok: true, templates: validated };
  }

  const limits = { MAX_TASKS, MAX_BODY_BYTES, MAX_TEXT_BYTES, byteLength, normalizeText, validDate, taskDescription, parseTask, validateText, validateTemplates };
  if (typeof module !== 'undefined' && module.exports) module.exports = limits;
  else root.TodoLimits = Object.freeze(limits);
})(typeof globalThis !== 'undefined' ? globalThis : this);
