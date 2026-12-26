**שלב 0: הכנה**

$$x_{i,m+1} = 1, \qquad w_{m+1} = b, \qquad s_i = \frac{n}{2\,n_{group}}, \qquad w_j = 0$$

**חוזרים על שלבים 1–8:**

**שלב 1: ציון, הסתברות, קנס**

$$z_i = \sum_{j=1}^{m+1} w_j x_{ij}, \qquad p_i = \frac{1}{1 + e^{-z_i}}, \qquad E_i = -y_i \ln p_i - (1 - y_i)\ln(1 - p_i)$$

**שלב 2: הפונקציה**

$$L = \frac{1}{2}\sum_{j=1}^{m+1} w_j^2 + C\sum_{i=1}^{n} s_i E_i$$

**שלב 3: השיפוע**

$$g_j = w_j + C\sum_{i=1}^{n} s_i (p_i - y_i)\,x_{ij}$$

באיטרציה הראשונה בלבד: Δ = ‖g⁽⁰⁾‖.

**שלב 4: עצירה**

$$\|g\| \le \varepsilon\,\|g^{(0)}\|, \qquad \varepsilon = tol \cdot \frac{\max(\min(n_+, n_-),\,1)}{n}$$

או כשמגיעים ל-t_max.

**שלב 5: העקמומיות**

$$D_i = s_i\, p_i (1 - p_i), \qquad H_{jj} = 1 + C\sum_{i=1}^{n} D_i x_{ij}^2, \qquad H_{jk} = C\sum_{i=1}^{n} D_i x_{ij} x_{ik}$$

**שלב 6: הצעד** (CG כקופסה שחורה)

$$H d \approx -g, \qquad \|-g - Hd\| \le 0.1\,\|g\|, \qquad \|d\| \le \Delta$$

אם במהלך החישוב ‖d‖ עובר את Δ, חותכים בגבול ועוצרים.

**שלב 7: בדיקת הצעד**

$$pred = -\left(g \cdot d + \tfrac{1}{2}\, d^\top H d\right), \qquad act = L(w) - L(w + d), \qquad \rho = \frac{act}{pred}$$

**שלב 8: קבלה או דחייה, ועדכון Δ**

$$act > 10^{-4} \cdot pred \;\Rightarrow\; w \leftarrow w + d$$

באיטרציה הראשונה בלבד: Δ ← min(Δ, ‖d‖). אחר כך:

$$\alpha = \max\left(0.25,\ \frac{-0.5\; g \cdot d}{L(w+d) - L(w) - g \cdot d}\right)$$

(אם המכנה ≤ 0, אז α = 4.)

$$\Delta \leftarrow \begin{cases} \min\big(\max(\alpha, 0.25)\,\|d\|,\ 0.5\,\Delta\big) & \rho < 10^{-4} \\[4pt] \max\big(0.25\,\Delta,\ \min(\alpha\|d\|,\ 0.5\,\Delta)\big) & 10^{-4} \le \rho < 0.25 \\[4pt] \max\big(0.25\,\Delta,\ \min(\alpha\|d\|,\ 4\,\Delta)\big) & 0.25 \le \rho < 0.75 \\[4pt] \max\big(\Delta,\ \min(\alpha\|d\|,\ 4\,\Delta)\big) & \rho \ge 0.75 \end{cases}$$

**פלט:** ‏w₁, …, w_m הם המשקלים, ו-b = w_{m+1}.