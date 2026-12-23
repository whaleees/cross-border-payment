"""Elliptic-curve figure for Chapter 2: point addition on the real curve and the
same kind of curve over F_17.

Usage: python scripts/curve_plot.py [figure_dir]
Writes kurva-eliptik.{png,svg}. Nothing is measured here; every number is computed.
"""
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT = (sys.argv[1] if len(sys.argv) > 1 else "figures") + "/"
BLUE, ORANGE, AQUA, INK, GRID = "#2a78d6", "#eb6834", "#1baf7a", "#0b0b0b", "#d9d8d4"

# (a) y^2 = x^3 - 2x + 5 over the reals, P = (1, 2), Q = (2, 3).
A, B = -2, 5
P, Q = (1, 2), (2, 3)
m = (Q[1] - P[1]) / (Q[0] - P[0])
x3 = m * m - P[0] - Q[0]
R = (x3, P[1] + m * (x3 - P[0]))          # third intersection of the line
S = (R[0], -R[1])                          # P + Q
assert abs(R[1] ** 2 - (R[0] ** 3 + A * R[0] + B)) < 1e-9
assert R == (-2, -1) and S == (-2, 1)

# (b) y^2 = x^3 + 2x + 2 over F_17.
p = 17
pts = [(x, y) for x in range(p) for y in range(p) if (y * y - (x ** 3 + 2 * x + 2)) % p == 0]
assert len(pts) == 18                     # plus O: 19 members, a prime

fig, (ax, bx) = plt.subplots(1, 2, figsize=(10, 4.6), gridspec_kw={"width_ratios": [1.15, 1]})

# panel (a)
yy, xx = np.meshgrid(np.linspace(-6, 6, 800), np.linspace(-2.6, 3.6, 800), indexing="ij")
ax.contour(xx, yy, yy ** 2 - (xx ** 3 + A * xx + B), levels=[0], colors=[BLUE], linewidths=2)
xs = np.array([-3.0, 3.2])
ax.plot(xs, P[1] + m * (xs - P[0]), color=GRID, lw=1.6, zorder=1)
ax.plot([R[0], S[0]], [R[1], S[1]], color=ORANGE, lw=1.4, ls="--", zorder=1)
for name, (px, py), c, dx, dy in [("P", P, INK, 0.12, 0.35), ("Q", Q, INK, 0.12, 0.3),
                                  ("R = −(P+Q)", R, INK, 0.25, -0.15), ("P + Q", S, ORANGE, 0.25, 0.1)]:
    ax.scatter([px], [py], color=c, zorder=3, s=36)
    ax.annotate(name, (px, py), (px + dx, py + dy), fontsize=10, color=c)
ax.axhline(0, color=GRID, lw=0.8)
ax.axvline(0, color=GRID, lw=0.8)
ax.set_xlim(-2.6, 3.6)
ax.set_ylim(-5, 6)
ax.set_title("(a) Bilangan real: $y^2 = x^3 - 2x + 5$", fontsize=10)

# panel (b)
bx.scatter(*zip(*pts), color=BLUE, s=34, zorder=3)
g = (5, 1)
bx.scatter([g[0]], [g[1]], color=ORANGE, s=60, zorder=4)
bx.annotate("$g = (5, 1)$", g, (g[0] - 1.2, g[1] - 1.9), fontsize=10, color=ORANGE)
# mirror axis y = p/2 and the pair g, -g = (5, p - 1): the F_17 analogue of reflecting over the x-axis
ng = (g[0], p - g[1])
assert ng in pts
bx.axhline(p / 2, color=GRID, lw=1.4, ls="--", zorder=1)
bx.plot([g[0], ng[0]], [g[1], ng[1]], color=ORANGE, lw=1.4, ls="--", zorder=2)
bx.scatter([ng[0]], [ng[1]], color=ORANGE, s=60, zorder=4)
bx.annotate("$-g = (5, 16)$", ng, (ng[0] - 1.5, ng[1] + 0.9), fontsize=10, color=ORANGE)
bx.annotate("sumbu pencerminan $y = 17/2$", (p - 0.4, p / 2 + 0.25), ha="right", fontsize=8.5, color="#6b6b66")
bx.set_xticks(range(0, p, 2))
bx.set_yticks(range(0, p, 2))
bx.set_xlim(-0.8, p - 0.2)
bx.set_ylim(-2.4, p + 1.4)
bx.grid(color=GRID, lw=0.6)
bx.set_axisbelow(True)
bx.set_title(r"(b) Medan hingga $\mathbb{F}_{17}$: $y^2 \equiv x^3 + 2x + 2$", fontsize=10)
bx.set_xlabel("$x$")
bx.set_ylabel("$y$")

for a in (ax, bx):
    for s in ("top", "right"):
        a.spines[s].set_visible(False)
fig.tight_layout()
fig.savefig(OUT + "kurva-eliptik.svg")
fig.savefig(OUT + "kurva-eliptik.png", dpi=200)
print("points over F_17:", len(pts), "+ O")
