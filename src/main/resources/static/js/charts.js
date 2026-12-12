(function (global) {
  'use strict';

  const HONEYPOT_THRESHOLD = 7.5;
  const MAX_ENTROPY = 8.0;
  const ASCII_START = 0x20;
  const ASCII_END = 0x7e;

  const MONO_FONT = '"Cascadia Code", "JetBrains Mono", Consolas, monospace';
  const SANS_FONT = '"Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif';

  function setupCanvas(canvas) {
    const parent = canvas.parentElement;
    if (!parent) {
      return null;
    }
    const width = Math.floor(parent.clientWidth);
    const height = Math.floor(parent.clientHeight);
    if (width <= 0 || height <= 0) {
      return null;
    }
    const dpr = Math.min(window.devicePixelRatio || 1, 3);
    const targetW = Math.round(width * dpr);
    const targetH = Math.round(height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, width, height };
  }

  function truncateLabel(name, maxLen) {
    if (!name || name.length <= maxLen) {
      return name || '';
    }
    return name.slice(0, maxLen - 1) + '…';
  }

  function formatByteHex(value) {
    return '0x' + value.toString(16).toUpperCase().padStart(2, '0');
  }

  function describeByteChar(value) {
    if (value === 0x20) return 'SPACE';
    if (value === 0x0a) return 'LF';
    if (value === 0x0d) return 'CR';
    if (value === 0x09) return 'TAB';
    if (value === 0x00) return 'NUL';
    if (value >= 0x21 && value <= 0x7e) {
      return "'" + String.fromCharCode(value) + "'";
    }
    return value < 0x20 ? 'CTRL' : 'NON-ASCII';
  }

  function drawRoundedTopRect(ctx, x, y, w, h, radius) {
    if (h <= 0 || w <= 0) return;
    const r = Math.min(radius, w / 2, h);
    ctx.beginPath();
    ctx.moveTo(x, y + h);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h);
    ctx.closePath();
    ctx.fill();
  }

  class EntropyComparisonChart {
    constructor(canvas, options) {
      this.canvas = canvas;
      this.options = options || {};
      this.files = [];
      this.selectedFile = null;
      this.hoveredIndex = -1;
      this.barGroups = [];

      this._onPointerMove = this._handlePointerMove.bind(this);
      this._onPointerLeave = this._handlePointerLeave.bind(this);
      this._onClick = this._handleClick.bind(this);

      this.canvas.addEventListener('mousemove', this._onPointerMove);
      this.canvas.addEventListener('mouseleave', this._onPointerLeave);
      this.canvas.addEventListener('click', this._onClick);

      if (typeof ResizeObserver !== 'undefined' && this.canvas.parentElement) {
        this._resizeObserver = new ResizeObserver(() => this.render());
        this._resizeObserver.observe(this.canvas.parentElement);
      }
    }

    setData(files, selectedFile) {
      this.files = Array.isArray(files) ? files : [];
      if (selectedFile !== undefined) {
        this.selectedFile = selectedFile;
      }
      if (this.hoveredIndex >= this.files.length) {
        this.hoveredIndex = -1;
      }
      this.render();
    }

    setSelectedFile(fileName) {
      this.selectedFile = fileName;
      this.render();
    }

    render() {
      const setup = setupCanvas(this.canvas);
      if (!setup) {
        return;
      }
      const { ctx, width, height } = setup;
      ctx.clearRect(0, 0, width, height);

      // Subtle canvas backdrop
      ctx.fillStyle = '#090e18';
      ctx.fillRect(0, 0, width, height);

      const pad = { top: 24, right: 18, bottom: 78, left: 48 };
      const plotW = Math.max(40, width - pad.left - pad.right);
      const plotH = Math.max(40, height - pad.top - pad.bottom);

      const yForEntropy = (val) => {
        const clamped = Math.max(0, Math.min(MAX_ENTROPY, Number(val) || 0));
        return pad.top + plotH - (clamped / MAX_ENTROPY) * plotH;
      };

      // Horizontal gridlines (0, 2, 4, 6, 8)
      ctx.lineWidth = 1;
      ctx.font = '11px ' + MONO_FONT;
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';

      [0, 2, 4, 6, 8].forEach((tick) => {
        const y = Math.round(yForEntropy(tick)) + 0.5;
        ctx.strokeStyle = tick === 0 ? 'rgba(148, 163, 184, 0.34)' : 'rgba(148, 163, 184, 0.12)';
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(pad.left + plotW, y);
        ctx.stroke();

        ctx.fillStyle = '#94a3b8';
        ctx.fillText(tick.toFixed(0), pad.left - 8, y);
      });

      // Y-axis unit label
      ctx.save();
      ctx.translate(14, pad.top + plotH / 2);
      ctx.rotate(-Math.PI / 2);
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#64748b';
      ctx.font = '10.5px ' + SANS_FONT;
      ctx.fillText('bits / byte', 0, 0);
      ctx.restore();

      // Empty state
      this.barGroups = [];
      if (!this.files.length) {
        ctx.fillStyle = '#64748b';
        ctx.font = '13px ' + SANS_FONT;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('No sandbox files loaded', pad.left + plotW / 2, pad.top + plotH / 2);
        return;
      }

      const count = this.files.length;
      const slotW = plotW / count;
      const groupW = Math.min(38, Math.max(10, slotW * 0.72));
      const barGap = Math.max(2, Math.min(4, groupW * 0.12));
      const barW = Math.max(4, (groupW - barGap) / 2);

      this.files.forEach((file, idx) => {
        const slotX = pad.left + idx * slotW;
        const groupX = slotX + (slotW - groupW) / 2;
        const isHovered = idx === this.hoveredIndex;
        const isSelected = file.fileName === this.selectedFile;

        this.barGroups.push({
          x: slotX,
          w: slotW,
          file,
          index: idx
        });

        // Subtle highlight band for selected or hovered file
        if (isHovered || isSelected) {
          ctx.fillStyle = isHovered
            ? 'rgba(34, 211, 238, 0.11)'
            : 'rgba(34, 211, 238, 0.06)';
          ctx.fillRect(slotX + 1, pad.top, Math.max(2, slotW - 2), plotH);
        }

        // Baseline bar
        const baseY = yForEntropy(file.initialEntropy);
        const baseH = pad.top + plotH - baseY;
        ctx.fillStyle = isHovered ? '#64748b' : '#475569';
        drawRoundedTopRect(ctx, groupX, baseY, barW, baseH, 3);

        // Current bar
        const curY = yForEntropy(file.currentEntropy);
        const curH = pad.top + plotH - curY;
        const isHigh = Boolean(file.encrypted) || file.currentEntropy >= HONEYPOT_THRESHOLD;

        if (isHigh) {
          const grad = ctx.createLinearGradient(0, curY, 0, pad.top + plotH);
          grad.addColorStop(0, '#f87171');
          grad.addColorStop(1, '#dc2626');
          ctx.fillStyle = grad;
        } else if (file.canary) {
          const grad = ctx.createLinearGradient(0, curY, 0, pad.top + plotH);
          grad.addColorStop(0, '#fbbf24');
          grad.addColorStop(1, '#d97706');
          ctx.fillStyle = grad;
        } else {
          const grad = ctx.createLinearGradient(0, curY, 0, pad.top + plotH);
          grad.addColorStop(0, '#34d399');
          grad.addColorStop(1, '#059669');
          ctx.fillStyle = grad;
        }
        drawRoundedTopRect(ctx, groupX + barW + barGap, curY, barW, curH, 3);

        // Value callout on hover
        if (isHovered) {
          ctx.fillStyle = isHigh ? '#fca5a5' : '#e2e8f0';
          ctx.font = '600 10px ' + MONO_FONT;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'bottom';
          ctx.fillText(
            Number(file.currentEntropy || 0).toFixed(2),
            groupX + barW + barGap + barW / 2,
            Math.max(pad.top + 10, curY - 3)
          );
        }

        // Rotated X-axis file label
        ctx.save();
        ctx.translate(slotX + slotW / 2, pad.top + plotH + 8);
        ctx.rotate(-Math.PI / 5.2);
        ctx.textAlign = 'right';
        ctx.textBaseline = 'top';
        ctx.font = (isSelected || isHovered ? '700 ' : '400 ') + '10.5px ' + MONO_FONT;
        if (isSelected || isHovered) {
          ctx.fillStyle = '#22d3ee';
        } else if (file.canary) {
          ctx.fillStyle = '#fbbf24';
        } else {
          ctx.fillStyle = '#94a3b8';
        }
        ctx.fillText(truncateLabel(file.fileName, 16), 0, 0);
        ctx.restore();
      });

      // Honeypot threshold line at 7.50 bits/byte (drawn on top of bars for clarity)
      const threshY = Math.round(yForEntropy(HONEYPOT_THRESHOLD)) + 0.5;
      ctx.save();
      ctx.strokeStyle = '#f87171';
      ctx.lineWidth = 1.6;
      ctx.setLineDash([6, 4]);
      ctx.beginPath();
      ctx.moveTo(pad.left, threshY);
      ctx.lineTo(pad.left + plotW, threshY);
      ctx.stroke();
      ctx.setLineDash([]);

      // Threshold pill badge
      const labelText = 'Honeypot Threshold (7.50)';
      ctx.font = '600 10.5px ' + MONO_FONT;
      const textW = ctx.measureText(labelText).width;
      const pillW = textW + 14;
      const pillH = 18;
      const pillX = pad.left + plotW - pillW - 6;
      const pillY = Math.max(4, threshY - pillH - 4);

      ctx.fillStyle = 'rgba(127, 29, 29, 0.92)';
      ctx.strokeStyle = 'rgba(248, 113, 113, 0.75)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(pillX, pillY, pillW, pillH, 4);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = '#fecaca';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(labelText, pillX + pillW / 2, pillY + pillH / 2 + 0.5);
      ctx.restore();
    }

    _handlePointerMove(event) {
      const rect = this.canvas.getBoundingClientRect();
      const x = event.clientX - rect.left;
      let found = -1;
      for (let i = 0; i < this.barGroups.length; i++) {
        const g = this.barGroups[i];
        if (x >= g.x && x <= g.x + g.w) {
          found = g.index;
          break;
        }
      }
      if (found !== this.hoveredIndex) {
        this.hoveredIndex = found;
        this.canvas.style.cursor = found >= 0 ? 'pointer' : 'default';
        this.render();
        if (typeof this.options.onHover === 'function') {
          this.options.onHover(found >= 0 ? this.files[found] : null);
        }
      }
    }

    _handlePointerLeave() {
      if (this.hoveredIndex !== -1) {
        this.hoveredIndex = -1;
        this.canvas.style.cursor = 'default';
        this.render();
        if (typeof this.options.onHover === 'function') {
          this.options.onHover(null);
        }
      }
    }

    _handleClick() {
      if (this.hoveredIndex >= 0 && this.files[this.hoveredIndex]) {
        if (typeof this.options.onSelect === 'function') {
          this.options.onSelect(this.files[this.hoveredIndex].fileName);
        }
      }
    }
  }

  class ByteHistogramChart {
    constructor(canvas, options) {
      this.canvas = canvas;
      this.options = options || {};
      this.data = null;
      this.hoveredByte = -1;
      this.plotBounds = null;

      this._onPointerMove = this._handlePointerMove.bind(this);
      this._onPointerLeave = this._handlePointerLeave.bind(this);

      this.canvas.addEventListener('mousemove', this._onPointerMove);
      this.canvas.addEventListener('mouseleave', this._onPointerLeave);

      if (typeof ResizeObserver !== 'undefined' && this.canvas.parentElement) {
        this._resizeObserver = new ResizeObserver(() => this.render());
        this._resizeObserver.observe(this.canvas.parentElement);
      }
    }

    setData(histogramResponse) {
      this.data = histogramResponse || null;
      this.hoveredByte = -1;
      this.render();
    }

    render() {
      const setup = setupCanvas(this.canvas);
      if (!setup) {
        return;
      }
      const { ctx, width, height } = setup;
      ctx.clearRect(0, 0, width, height);

      ctx.fillStyle = '#090e18';
      ctx.fillRect(0, 0, width, height);

      const pad = { top: 24, right: 16, bottom: 32, left: 48 };
      const plotW = Math.max(60, width - pad.left - pad.right);
      const plotH = Math.max(40, height - pad.top - pad.bottom);
      this.plotBounds = { left: pad.left, top: pad.top, width: plotW, height: plotH };

      const counts = this.data && Array.isArray(this.data.histogram) ? this.data.histogram : null;
      if (!counts || counts.length !== 256) {
        ctx.fillStyle = '#64748b';
        ctx.font = '13px ' + SANS_FONT;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('Select a sandbox file to inspect its 256-byte frequency histogram', pad.left + plotW / 2, pad.top + plotH / 2);
        return;
      }

      let maxCount = 0;
      let totalBytes = 0;
      for (let i = 0; i < 256; i++) {
        const c = counts[i] || 0;
        totalBytes += c;
        if (c > maxCount) maxCount = c;
      }
      const scaleMax = Math.max(1, maxCount * 1.12);
      const uniformMean = totalBytes / 256;

      // Shaded Printable ASCII band (0x20 - 0x7E)
      const asciiX0 = pad.left + (ASCII_START / 256) * plotW;
      const asciiX1 = pad.left + ((ASCII_END + 1) / 256) * plotW;
      ctx.fillStyle = 'rgba(34, 211, 238, 0.08)';
      ctx.fillRect(asciiX0, pad.top, asciiX1 - asciiX0, plotH);

      ctx.strokeStyle = 'rgba(34, 211, 238, 0.24)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(asciiX0 + 0.5, pad.top);
      ctx.lineTo(asciiX0 + 0.5, pad.top + plotH);
      ctx.moveTo(asciiX1 - 0.5, pad.top);
      ctx.lineTo(asciiX1 - 0.5, pad.top + plotH);
      ctx.stroke();

      ctx.fillStyle = 'rgba(34, 211, 238, 0.85)';
      ctx.font = '600 10px ' + MONO_FONT;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'bottom';
      ctx.fillText('Printable ASCII (0x20–0x7E)', (asciiX0 + asciiX1) / 2, pad.top - 5);

      // Horizontal Y gridlines (0%, 50%, 100% of scaleMax)
      ctx.font = '10.5px ' + MONO_FONT;
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      [0, 0.5, 1].forEach((ratio) => {
        const y = Math.round(pad.top + plotH - ratio * plotH) + 0.5;
        ctx.strokeStyle = ratio === 0 ? 'rgba(148, 163, 184, 0.34)' : 'rgba(148, 163, 184, 0.12)';
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(pad.left + plotW, y);
        ctx.stroke();

        const tickVal = Math.round(scaleMax * ratio);
        ctx.fillStyle = '#94a3b8';
        ctx.fillText(String(tickVal), pad.left - 7, y);
      });

      // Draw 256 byte bars
      const isEncrypted = Boolean(this.data.encrypted);
      const stepW = plotW / 256;
      const barW = Math.max(1, stepW - (stepW > 2.2 ? 0.5 : 0));

      for (let b = 0; b < 256; b++) {
        const count = counts[b] || 0;
        if (count <= 0 && b !== this.hoveredByte) continue;
        const barH = (count / scaleMax) * plotH;
        const x = pad.left + b * stepW;
        const y = pad.top + plotH - barH;

        if (b === this.hoveredByte) {
          ctx.fillStyle = 'rgba(255, 255, 255, 0.12)';
          ctx.fillRect(x, pad.top, Math.max(2, stepW), plotH);
          ctx.fillStyle = '#f8fafc';
        } else if (isEncrypted) {
          ctx.fillStyle = '#ef4444';
        } else if (b >= ASCII_START && b <= ASCII_END) {
          ctx.fillStyle = '#22d3ee';
        } else {
          ctx.fillStyle = '#f59e0b';
        }

        if (barH > 0) {
          ctx.fillRect(x, y, barW, Math.max(1, barH));
        }
      }

      // Uniform distribution mean line (N / 256)
      if (uniformMean > 0) {
        const meanY = Math.round(pad.top + plotH - (uniformMean / scaleMax) * plotH) + 0.5;
        ctx.save();
        ctx.strokeStyle = isEncrypted ? 'rgba(253, 224, 71, 0.85)' : 'rgba(148, 163, 184, 0.55)';
        ctx.lineWidth = 1.2;
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(pad.left, meanY);
        ctx.lineTo(pad.left + plotW, meanY);
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = isEncrypted ? '#fde047' : '#94a3b8';
        ctx.font = '600 9.5px ' + MONO_FONT;
        ctx.textAlign = 'right';
        ctx.textBaseline = 'bottom';
        ctx.fillText('Uniform Avg (' + uniformMean.toFixed(1) + ')', pad.left + plotW - 4, Math.max(pad.top + 12, meanY - 3));
        ctx.restore();
      }

      // X-axis hex ticks
      const hexTicks = [0x00, 0x20, 0x40, 0x60, 0x7e, 0xa0, 0xc0, 0xe0, 0xff];
      ctx.font = '10.5px ' + MONO_FONT;
      ctx.textBaseline = 'top';
      hexTicks.forEach((byteVal) => {
        const x = pad.left + ((byteVal + 0.5) / 256) * plotW;
        ctx.strokeStyle = 'rgba(148, 163, 184, 0.32)';
        ctx.beginPath();
        ctx.moveTo(x, pad.top + plotH);
        ctx.lineTo(x, pad.top + plotH + 4);
        ctx.stroke();

        ctx.fillStyle = (byteVal === 0x20 || byteVal === 0x7e) ? '#22d3ee' : '#94a3b8';
        ctx.textAlign = byteVal === 0x00 ? 'left' : (byteVal === 0xff ? 'right' : 'center');
        ctx.fillText(formatByteHex(byteVal), x, pad.top + plotH + 7);
      });
    }

    _handlePointerMove(event) {
      if (!this.plotBounds || !this.data || !Array.isArray(this.data.histogram)) {
        return;
      }
      const rect = this.canvas.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const { left, width } = this.plotBounds;
      if (x < left || x > left + width) {
        this._handlePointerLeave();
        return;
      }
      const idx = Math.max(0, Math.min(255, Math.floor(((x - left) / width) * 256)));
      if (idx !== this.hoveredByte) {
        this.hoveredByte = idx;
        this.render();
        if (typeof this.options.onHover === 'function') {
          const count = this.data.histogram[idx] || 0;
          const total = this.data.histogram.reduce((acc, v) => acc + (v || 0), 0);
          const percent = total > 0 ? (count / total) * 100 : 0;
          this.options.onHover({
            byteVal: idx,
            hex: formatByteHex(idx),
            charLabel: describeByteChar(idx),
            count,
            percent
          });
        }
      }
    }

    _handlePointerLeave() {
      if (this.hoveredByte !== -1) {
        this.hoveredByte = -1;
        this.render();
        if (typeof this.options.onHover === 'function') {
          this.options.onHover(null);
        }
      }
    }
  }

  global.SocCharts = {
    EntropyComparisonChart,
    ByteHistogramChart,
    HONEYPOT_THRESHOLD
  };
})(window);
