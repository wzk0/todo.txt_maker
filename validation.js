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

  function recIssue(value, token) {
    const withUnit = /^\+?(\d+)([hdbwmqy])$/.exec(value);
    if (withUnit) return Number(withUnit[1]) > 0 ? '' : `重复周期「${token}」无效：重复间隔必须大于 0`;
    const weekday = /^\+?(\d+)$/.exec(value);
    if (weekday) return Number(weekday[1]) <= 7 ? '' : `重复周期「${token}」无效：每周几应为 0–7，或附加单位 h/d/b/w/m/q/y`;
    return `重复周期「${token}」无法识别，当前仅支持 rec:[+]数字[单位]（单位 h/d/b/w/m/q/y）或单个数字 0–7 表示每周几`;
  }

  function validRec(value) {
    return recIssue(value, '') === '';
  }

  // Prose can mention field-like strings inside URLs, e-mail addresses, quotes,
  // inline code or JSON. Mask those spans (same length, so offsets survive)
  // before scanning for standalone todo.txt fields.
  function maskNonTaskContext(text) {
    const patterns = [
      /`[^`]*`/g,
      /"(?:[^"\\\n]|\\.)*"/g,
      /\{[^{}\n]*\}/g,
      /\b(?:https?|ftp):\/\/\S+/gi,
      /\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g
    ];
    let masked = text;
    for (const pattern of patterns) masked = masked.replace(pattern, match => match.replace(/[^\s]/g, ' '));
    return masked;
  }

  // todo.txt permits unstructured prose. Recognizable structural markers must be valid.
  // A leading ASCII-letter parenthesized marker denotes priority; dates in prefixes
  // and the known due:/t:/rec:/pri: fields are verified. Unknown key:value fields are preserved.
  function parseTask(line) {
    let body = line, completed = false, priority = false, structuralIssue = false, offset = 0;
    const errors = [];
    const fail = (message, start = 0, end = line.length) => { if (!structuralIssue) errors.push({ message, start, end }); };
    if (/^\s+(?:x(?:\s|$)|\([A-Za-z]+\)|\d{4}-\d{1,2}-\d{1,2})/.test(body)) {
      errors.push({ message: '完成标记、优先级和前置日期必须从行首开始', start: 0, end: line.length });
      structuralIssue = true;
      const trimmed = body.trimStart();
      offset += body.length - trimmed.length;
      body = trimmed;
    }
    if (body === 'x' || /^x\t/.test(body)) {
      fail('完成标记必须是小写 x 后接空格及任务内容', offset, offset + 1);
      const next = body.slice(1).trimStart();
      offset += body.length - next.length;
      body = next; completed = true;
    } else if (body.startsWith('x ')) {
      completed = true; body = body.slice(2); offset += 2;
    } else if (/^X\s+(?:\d{4}-\d{1,2}-\d{1,2}|\([A-Za-z]+\))/.test(body)) {
      fail('完成标记必须使用小写 x', offset, offset + 1);
      completed = true; body = body.slice(2); offset += 2;
    }

    function takePriority() {
      const valid = body.match(/^\(([A-Z])\) /);
      if (valid) {
        if (priority) fail('一项任务只能有一个前置优先级', offset, offset + valid[0].length);
        priority = true; body = body.slice(valid[0].length); offset += valid[0].length;
        return;
      }
      const likePriority = body.match(/^\([A-Za-z]+\)(?:\s+|$|(?=\S))/);
      if (likePriority) {
        fail('优先级格式应为 (A) 至 (Z)，并在括号后使用空格', offset, offset + likePriority[0].length);
        body = body.slice(likePriority[0].length); offset += likePriority[0].length;
      }
    }

    function takeDate() {
      const token = body.match(/^\S+/)?.[0] || '';
      if (!/^\d{4}-\d{1,2}-\d{1,2}/.test(token)) return false;
      if (!validDate(token)) fail(`日期「${token}」无效，应为有效的 YYYY-MM-DD 日期`, offset, offset + token.length);
      const next = body.slice(token.length).replace(/^ /, '');
      offset += body.length - next.length;
      body = next;
      return true;
    }

    takePriority();
    if (completed) takeDate();
    takeDate();
    if (completed && !priority) takePriority();
    if (!body.trim()) fail('任务内容不能为空');

    if (!structuralIssue) {
      const masked = maskNonTaskContext(body);
      const seen = {}, bareFields = [];
      let firstDue = '', firstDueSpan = null, firstThreshold = '', firstThresholdSpan = null;
      for (const entry of masked.matchAll(/\S+/g)) {
        const token = body.slice(entry.index, entry.index + entry[0].length);
        const field = /^(due|t|rec|pri):(.*)$/.exec(token);
        if (!field) continue;
        const name = field[1], value = field[2], start = offset + entry.index, end = start + token.length;
        if (!value) {
          bareFields.push({ name: `${name}:`, start, end });
          continue;
        }
        if (name === 'due' || name === 't' || name === 'rec') {
          if (seen[name]) errors.push({ message: `同一行出现多个「${name}:」字段，仅第一个生效`, start, end });
          else seen[name] = true;
        }
        if (name === 'due') {
          if (!validDate(value)) errors.push({ message: `截止日期「${token}」无效，应为 due:YYYY-MM-DD`, start, end });
          else if (!firstDue) { firstDue = value; firstDueSpan = { start, end }; }
        } else if (name === 't') {
          if (!validDate(value)) errors.push({ message: `阈值日期「${token}」无效，应为 t:YYYY-MM-DD`, start, end });
          else if (!firstThreshold) { firstThreshold = value; firstThresholdSpan = { start, end }; }
        } else if (name === 'rec') {
          const issue = recIssue(value, token);
          if (issue) errors.push({ message: issue, start, end });
        } else if (!/^[A-Z]$/.test(value)) {
          errors.push({ message: `优先级「${token}」无效，应为 pri:A 至 pri:Z`, start, end });
        }
      }
      if (bareFields.length) errors.push({ message: `疑似残缺的字段 ${[...new Set(bareFields.map(field => field.name))].join('、')}，请补充值或改为普通文本`, start: bareFields[0].start, end: bareFields.at(-1).end });
      if (firstDue && firstThreshold && firstThreshold > firstDue) errors.push({ message: '阈值日期晚于截止日期', start: firstThresholdSpan.start, end: firstThresholdSpan.end });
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
    if (enforceLimits && byteLength(text) > MAX_TEXT_BYTES) return error('TXT 文件不得超过 128 KiB', null, [{ line: null, message: 'TXT 文件不得超过 128 KiB', limit: true }]);
    let count = 0;
    const issues = [];
    const lines = text.split('\n');
    const addIssue = (line, message, limit = false, start = null, end = null) => { if (issues.length < 128) issues.push({ line, message, ...(limit ? { limit: true } : {}), ...(Number.isInteger(start) ? { start, end } : {}) }); };
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u2028\u2029]/.test(line)) addIssue(index + 1, '文本含有非法控制字符');
      if (!line.trim()) continue;
      count++;
      if (enforceLimits && count > MAX_TASKS) { addIssue(index + 1, `每份清单最多 ${MAX_TASKS} 项任务`, true); continue; }
      const parsed = parseTask(line);
      for (const issue of parsed.errors) addIssue(index + 1, issue.message, false, issue.start, issue.end);
      const size = byteLength(parsed.description);
      if (enforceLimits && size > MAX_BODY_BYTES) addIssue(index + 1, `任务正文为 ${size} 字节，最多 ${MAX_BODY_BYTES} 字节`, true);
    }
    if (issues.length) {
      const first = issues[0];
      return { ...error(first.line?`第 ${first.line} 行：${first.message}`:first.message, first.line, issues) };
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

  const limits = { MAX_TASKS, MAX_BODY_BYTES, MAX_TEXT_BYTES, byteLength, normalizeText, validDate, validRec, taskDescription, parseTask, validateText, validateTemplates };
  if (typeof module !== 'undefined' && module.exports) module.exports = limits;
  else root.TodoLimits = Object.freeze(limits);
})(typeof globalThis !== 'undefined' ? globalThis : this);
