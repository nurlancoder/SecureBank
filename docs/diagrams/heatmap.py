import json, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle
plt.rcParams['font.family'] = 'Inter'
T = json.load(open('threats.json'))
col = lambda r: '#F4D6D3' if r >= 6 else ('#F6E7C8' if r >= 3 else '#DCEBE2')
fig, ax = plt.subplots(figsize=(9, 6.6), dpi=200); ax.set_xlim(-0.9, 3.05); ax.set_ylim(-0.75, 3.35); ax.axis('off')
labels = {1: 'Aşağı (1)', 2: 'Orta (2)', 3: 'Yüksək (3)'}
for e in (1, 2, 3):
    for t in (1, 2, 3):
        x, y = t - 1, e - 1
        ax.add_patch(Rectangle((x, y), 1, 1, fc=col(e * t), ec='white', lw=3))
        ids = [d['id'] for d in T if d['e'] == e and d['t'] == t]
        ax.text(x + 0.06, y + 0.9, f'{e}×{t} = {e*t}', fontsize=9, color='#5E6672', va='top')
        lines = [', '.join(ids[i:i + 3]) for i in range(0, len(ids), 3)]
        ax.text(x + 0.5, y + 0.45, '\n'.join(lines), ha='center', va='center', fontsize=12.5, weight='bold', color='#1B2A41', linespacing=1.5)
for v in (1, 2, 3):
    ax.text(v - 0.5, -0.12, labels[v], ha='center', va='top', fontsize=11, color='#1F2328')
    ax.text(-0.08, v - 0.5, labels[v], ha='right', va='center', fontsize=11, color='#1F2328')
ax.text(1.5, -0.55, 'TƏSİR', ha='center', fontsize=12, weight='bold', color='#1B2A41')
ax.text(-0.82, 1.5, 'EHTİMAL', rotation=90, ha='center', va='center', fontsize=12, weight='bold', color='#1B2A41')
ax.text(1.5, 3.2, 'Risk matrisi: Risk = Ehtimal × Təsir', ha='center', fontsize=14, weight='bold', color='#1B2A41')
plt.savefig('./risk-matrix.png', bbox_inches='tight', facecolor='white', pad_inches=0.1)
