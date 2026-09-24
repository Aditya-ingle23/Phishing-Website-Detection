import os
import sys
import json
import joblib
import pandas as pd
import streamlit as st


# --------------------------------------------------
# Paths
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)

MODEL_PATH = os.path.join(
    PROJECT_DIR,
    "models",
    "xgboost_phishing_model.pkl"
)

FEATURE_PATH = os.path.join(
    PROJECT_DIR,
    "models",
    "feature_names.json"
)


# --------------------------------------------------
# Feature extractor
# --------------------------------------------------

sys.path.insert(0, BASE_DIR)

from feature_extractor import extract_features


# --------------------------------------------------
# Page configuration
# --------------------------------------------------

st.set_page_config(
    page_title="Phishing Website Detection",
    page_icon="🛡️",
    layout="centered"
)


# --------------------------------------------------
# Load model
# --------------------------------------------------

@st.cache_resource
def load_model():

    model = joblib.load(MODEL_PATH)

    with open(FEATURE_PATH, "r") as f:
        feature_names = json.load(f)

    return model, feature_names


model, feature_names = load_model()


# --------------------------------------------------
# Header
# --------------------------------------------------

st.title("🛡️ Phishing Website Detection System")

st.write(
    """
    Enter a website URL to analyze its URL and webpage
    characteristics using a trained XGBoost machine learning model.
    """
)

st.divider()


# --------------------------------------------------
# URL input
# --------------------------------------------------

st.subheader("Enter Website URL")

url = st.text_input(
    "Website URL",
    placeholder="https://example.com"
)


# --------------------------------------------------
# Prediction
# --------------------------------------------------

if st.button(
    "🔍 Analyze Website",
    use_container_width=True
):

    if not url.strip():

        st.warning("Please enter a website URL.")

    else:

        with st.spinner(
            "Analyzing website..."
        ):

            try:

                features = extract_features(url)

                input_values = [
                    features[name]
                    for name in feature_names
                ]

                input_df = pd.DataFrame(
                    [input_values],
                    columns=feature_names
                )

                prediction = model.predict(
                    input_df
                )[0]

                probabilities = model.predict_proba(
                    input_df
                )[0]

                confidence = max(
                    probabilities
                ) * 100


                # -----------------------------
                # Result
                # -----------------------------

                st.divider()

                st.subheader(
                    "Analysis Result"
                )

                if prediction == 1:

                    st.error(
                        "⚠️ The model classified this "
                        "website as Class 1."
                    )

                else:

                    st.success(
                        "✅ The model classified this "
                        "website as Class 0."
                    )


                st.metric(
                    "Model Confidence",
                    f"{confidence:.2f}%"
                )


                # -----------------------------
                # Probability
                # -----------------------------

                st.subheader(
                    "Prediction Probabilities"
                )

                probability_df = pd.DataFrame(
                    {
                        "Class": [
                            "Class 0",
                            "Class 1"
                        ],
                        "Probability": probabilities
                    }
                )

                probability_df = (
                    probability_df
                    .set_index("Class")
                )

                st.bar_chart(
                    probability_df
                )


                # -----------------------------
                # Extracted features
                # -----------------------------

                with st.expander(
                    "View extracted features"
                ):

                    feature_df = pd.DataFrame(
                        {
                            "Feature":
                                list(features.keys()),
                            "Value":
                                list(features.values())
                        }
                    )

                    st.dataframe(
                        feature_df,
                        use_container_width=True
                    )


                # -----------------------------
                # Disclaimer
                # -----------------------------

                st.info(
                    """
                    This application is an academic machine
                    learning prototype. The prediction should
                    not be treated as a definitive security
                    verdict.
                    """
                )


            except Exception as e:

                st.error(
                    f"Unable to analyze this URL: {e}"
                )


# --------------------------------------------------
# Model information
# --------------------------------------------------

st.divider()

st.subheader("Model Information")

col1, col2 = st.columns(2)

with col1:

    st.metric(
        "Algorithm",
        "XGBoost"
    )

with col2:

    st.metric(
        "Features",
        "30"
    )

st.caption(
    "Model evaluation on the held-out test set: "
    "95.98% accuracy and 95.84% F1-score."
)