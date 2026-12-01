import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, Rectangle, FancyArrowPatch
plt.rcParams['font.family'] = 'Inter'
INK, RED = '#1B2A41', '#B42318'
fig, ax = plt.subplots(figsize=(15, 2.6), dpi=200); ax.set_xlim(0, 15); ax.set_ylim(0, 2.6); ax.axis('off'); ax.set_aspect('equal')
items = [('Proses', 'məlumatı emal edir\n(1.0 … 6.0)'), ('Xarici obyekt', 'sistemin nəzarətindən\nkənar aktor'), ('Məlumat anbarı', 'daimi və ya müvəqqəti\nsaxlanma (D1 … D5)'), ('Məlumat axını', 'elementlər arasında\nməlumat (F1 … F20)'), ('Etibar sərhədi', 'etibar zonasının\ndəyişdiyi yer (TB1, TB2)')]
for i, (h, d) in enumerate(items):
    cx = 1.5 + i * 3.0; cy = 1.75
    if i == 0: ax.add_patch(Circle((cx, cy), 0.48, fc='white', ec=INK, lw=1.7))
    if i == 1: ax.add_patch(Rectangle((cx - 0.48, cy - 0.48), 0.96, 0.96, fc='white', ec=INK, lw=1.7))
    if i == 2:
        for yy in (cy - 0.3, cy + 0.3): ax.plot([cx - 0.75, cx + 0.75], [yy, yy], color=INK, lw=1.7)
    if i == 3: ax.add_patch(FancyArrowPatch((cx - 0.75, cy), (cx + 0.75, cy), arrowstyle='-|>', mutation_scale=16, lw=1.4, color='#3D4654'))
    if i == 4: ax.add_patch(Rectangle((cx - 0.6, cy - 0.45), 1.2, 0.9, fill=False, ls=(0, (4, 3)), lw=1.6, ec=RED))
    ax.text(cx, 0.95, h, ha='center', va='center', fontsize=13, weight='bold', color=INK)
    ax.text(cx, 0.38, d, ha='center', va='center', fontsize=10.5, color='#5E6672', linespacing=1.2)
plt.savefig('./dfd-legend.png', bbox_inches='tight', facecolor='white', pad_inches=0.1)
