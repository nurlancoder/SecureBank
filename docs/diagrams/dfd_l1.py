import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, Rectangle, FancyArrowPatch
import numpy as np
plt.rcParams['font.family'] = 'Inter'
INK, LINE, RED = '#1B2A41', '#3D4654', '#B42318'
fig, ax = plt.subplots(figsize=(18, 11), dpi=200)
ax.set_xlim(0, 18); ax.set_ylim(0, 11); ax.axis('off'); ax.set_aspect('equal')
R = 0.9
P = {'1.0': (5.2, 8.2, 'Autentifikasiya'), '3.0': (5.2, 5.4, 'Idempotency\nyoxlaması'), '2.0': (5.2, 2.4, 'Hesablar və\ntarixçə'),
     '5.0': (9.4, 8.2, 'Audit\njurnalı'), '4.0': (9.4, 5.4, 'Köçürmə\nemalı'), '6.0': (9.4, 1.0, 'İnzibati və\naudit sorğuları')}
E = {'C': (1.3, 5.4, 'Müştəri'), 'A': (1.3, 1.0, 'Admin /\nAuditor')}
EW, EH = 1.6, 1.3
SL, SW, SH = 14.3, 3.2, 0.8   # store left x, width, height
D = {'D1': (9.6, 'users'), 'D5': (8.2, 'audit_logs'), 'D4': (6.8, 'idempotency_records'), 'D2': (5.4, 'accounts'), 'D3': (3.4, 'transfers, ledger')}

ax.add_patch(Rectangle((3.6, 0.0), 9.2, 10.25, fill=False, ls=(0, (5, 3)), lw=1.6, ec=RED))
ax.text(3.6, 10.42, 'TB1 · Server — bütün giriş verilənləri etibarsız sayılır', color=RED, fontsize=11.5, va='center')
ax.add_patch(Rectangle((13.95, 2.7), 3.9, 7.55, fill=False, ls=(0, (5, 3)), lw=1.6, ec=RED))
ax.text(13.95, 10.42, 'TB2 · Verilənlər bazası', color=RED, fontsize=11.5, va='center')

for k, (x, y, t) in P.items():
    ax.add_patch(Circle((x, y), R, fc='white', ec=INK, lw=1.7, zorder=3))
    ax.text(x, y + 0.3, k, ha='center', va='center', fontsize=12.5, weight='bold', color=INK, zorder=4)
    ax.text(x, y - 0.18, t, ha='center', va='center', fontsize=10.3, color='#1F2328', zorder=4, linespacing=1.1)
for k, (x, y, t) in E.items():
    ax.add_patch(Rectangle((x - EW / 2, y - EH / 2), EW, EH, fc='white', ec=INK, lw=1.7, zorder=3))
    ax.text(x, y, t, ha='center', va='center', fontsize=12.5, color='#1F2328', zorder=4)
for k, (y, t) in D.items():
    for yy in (y - SH / 2, y + SH / 2):
        ax.plot([SL, SL + SW], [yy, yy], color=INK, lw=1.7, zorder=3)
    ax.text(SL + 0.55, y, k, ha='left', va='center', fontsize=12, weight='bold', color=INK, zorder=4)
    ax.text(SL + 1.15, y, t, ha='left', va='center', fontsize=11.5, color='#1F2328', zorder=4)

def onc(p, ang):  # point on process circle at angle (deg)
    x, y, _ = P[p]; a = np.radians(ang); return (x + R * np.cos(a), y + R * np.sin(a))
def path(pts, label=None, seg=0, t=0.5, dy=0.22, dx=0.0, ha='center'):
    pts = [np.array(p, float) for p in pts]
    for a, b in zip(pts[:-2], pts[1:-1]):
        ax.plot([a[0], b[0]], [a[1], b[1]], color=LINE, lw=1.15, zorder=2, solid_capstyle='round')
    ax.add_patch(FancyArrowPatch(pts[-2], pts[-1], arrowstyle='-|>', mutation_scale=13, lw=1.15, color=LINE, zorder=2, shrinkA=0, shrinkB=0))
    if label:
        a, b = pts[seg], pts[seg + 1]; m = a + (b - a) * t
        ax.text(m[0] + dx, m[1] + dy, label, ha=ha, va='center', fontsize=9.6, color='#1F2328', zorder=5, bbox=dict(boxstyle='round,pad=0.16', fc='white', ec='none'))

cx, cy = E['C'][:2]; ax_, ay = E['A'][:2]; ex = cx + EW / 2
# Müştəri <-> 1.0 / 3.0 / 2.0
path([(ex, cy + 0.45), (2.6, cy + 0.45), (2.6, 8.35), onc('1.0', 170)], 'F1: username, parol', seg=1, t=0.5, dx=-0.12, dy=0, ha='right')
path([onc('1.0', 190), (2.85, 8.05), (2.85, cy + 0.3), (ex, cy + 0.3)], 'F2: JWT', seg=1, t=0.55, dx=0.12, dy=0, ha='left')
path([(ex, cy + 0.08), onc('3.0', 175)], 'F5: köçürmə + Idempotency-Key', dy=0.27, t=0.6)
path([onc('3.0', 185), (ex, cy - 0.08)], 'F6: 201 / 422 / təkrar cavab', dy=-0.24, t=0.38)
path([(ex, cy - 0.3), (2.85, cy - 0.3), (2.85, 2.55), onc('2.0', 170)], 'F3: hesab sorğusu + JWT', seg=1, t=0.45, dx=0.12, dy=0, ha='left')
path([onc('2.0', 190), (2.6, 2.25), (2.6, cy - 0.45), (ex, cy - 0.45)], 'F4: hesab, tarixçə', seg=1, t=0.5, dx=-0.12, dy=0, ha='right')
# daxili axınlar
path([onc('1.0', 0), onc('5.0', 180)], 'F15: giriş hadisəsi')
path([onc('3.0', 0), onc('4.0', 180)], 'F9: yeni köçürmə')
path([onc('4.0', 90), onc('5.0', 270)], 'F14: maliyyə hadisəsi', dy=0, dx=0.12, ha='left', t=0.22)
# Admin <-> 6.0
path([(ax_ + EW / 2, ay + 0.12), onc('6.0', 172)], 'F17: mədaxil, audit sorğusu', t=0.3, dy=0.24)
path([onc('6.0', 188), (ax_ + EW / 2, ay - 0.12)], 'F18: audit, verify nəticəsi', t=0.7, dy=-0.24)
# Verilənlər bazasına axınlar
path([onc('1.0', 90), (5.2, 9.6), (SL, 9.6)], 'F7: heş yoxlaması, sayğac', seg=1, t=0.45)
path([onc('5.0', 0), (SL, 8.2)], 'F16: append-only yazı', t=0.5)
path([onc('3.0', 40), (7.0, onc('3.0', 40)[1]), (7.0, 6.8), (SL, 6.8)], 'F8: INSERT … ON CONFLICT', seg=2, t=0.8)
path([onc('4.0', 0), (SL, 5.55)], 'F10: FOR UPDATE, UPDATE balance', t=0.52)
path([onc('4.0', 315), (onc('4.0', 315)[0], 3.55), (SL, 3.55)], 'F11: transfer,\ndebet + kredit', seg=0, t=0.5, dy=0, dx=-0.12, ha='right')
path([onc('2.0', 20), (12.2, onc('2.0', 20)[1]), (12.2, 5.25), (SL, 5.25)], 'F12: owner_id = sub', seg=0, t=0.3, dy=0.2)
path([onc('2.0', 0), (13.0, 2.4), (13.0, 3.25), (SL, 3.25)], 'F13: tarixçə (parametrli)', seg=0, t=0.3, dy=-0.22)
path([onc('6.0', 0), (13.4, 1.0), (13.4, 8.05), (SL, 8.05)], 'F19: oxu, HMAC yoxlaması', seg=0, t=0.5, dy=0.22)
path([onc('6.0', 30), (11.6, onc('6.0', 30)[1]), (11.6, 5.1), (SL, 5.1)], 'F20: mədaxil', seg=1, t=0.72, dy=0.0, dx=-0.12, ha='right')

ax.text(9.0, 10.85, 'DFD — Səviyyə 1: SecureBank API-nin daxili prosesləri', ha='center', va='center', fontsize=15, weight='bold', color=INK)
for ext in ('png', 'svg'):
    plt.savefig(f'./dfd-level1.{ext}', bbox_inches='tight', facecolor='white', pad_inches=0.15)
