import pandas as pd
from sklearn.ensemble import IsolationForest


def train_model(df):

    # If accidentally passed CSV path, still support it
    if isinstance(df, str):
        df = pd.read_csv(df)

    X = df[['Avg_Size', 'Entropy', 'Packet_Count']]

    model = IsolationForest(
        contamination=0.1,
        random_state=42
    )
    

    model.fit(X)

    return model


def predict(model, X):

    preds = model.predict(X)

    return preds