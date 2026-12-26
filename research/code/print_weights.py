import joblib

model = joblib.load("../osv_run/model_osv.joblib")
models = model["models"]

# column names, in the same order as the weights: first the words, then the struct names
names = list(models["tf"].get_feature_names_out()) + list(models["dv"].feature_names_)
weights = models["lr"].coef_[0]

# highest weight first
ranked = sorted(zip(names, weights), key=lambda pair: pair[1], reverse=True)

for position, (name, weight) in enumerate(ranked[:100], start=1):
    print(f"{position:>3}  {weight:+.3f}  {name}")

print("b:", models["lr"].intercept_[0])