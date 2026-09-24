# Phishing Website Detection System Using Machine Learning

## 1. Project Overview

This project develops a machine-learning-based prototype for classifying website records using characteristics associated with phishing websites.

The project uses the **UCI Phishing Websites Dataset** and evaluates multiple classification algorithms. An XGBoost classifier achieved the highest performance among the evaluated models on the held-out test set.

A Streamlit interface is included to demonstrate a URL-analysis workflow.

> **Important:** The Streamlit URL interface is an academic prototype. Some of the original dataset features require external information and cannot be reproduced perfectly from a URL alone. Therefore, the live interface should not be treated as a production-grade security scanner.

## 2. Objectives

- Analyze website characteristics associated with phishing detection.
- Clean and prepare the dataset for machine learning.
- Train multiple classification models.
- Compare model performance using accuracy, precision, recall, and F1-score.
- Select the best-performing model based on the evaluation results.
- Save the trained model for reuse.
- Build a Streamlit prototype for URL-based analysis.

## 3. Dataset

The project uses the **Phishing Websites** dataset from the UCI Machine Learning Repository.

- Original instances: 11,055
- Features: 30
- Target: `Result`
- Missing values: None according to the UCI dataset documentation.
- Duplicate records were identified and removed during preprocessing.
- Records after duplicate removal in this project: 5,849.

Dataset source:

https://archive.ics.uci.edu/dataset/327/phishing

Dataset DOI: https://doi.org/10.24432/C51W2X

## 4. Technologies Used

- Python
- Pandas
- NumPy
- SciPy
- Scikit-learn
- XGBoost
- Joblib
- Matplotlib
- Seaborn
- Streamlit
- Requests
- BeautifulSoup
- Python-WHOIS

## 5. Machine Learning Models

The following models were evaluated:

1. Logistic Regression
2. Decision Tree
3. Random Forest
4. XGBoost

## 6. Model Performance

| Model | Accuracy | Precision | Recall | F1-Score |
|---|---:|---:|---:|---:|
| Logistic Regression | 90.17% | 89.22% | 90.64% | 89.92% |
| Decision Tree | 93.42% | 94.54% | 91.70% | 93.09% |
| Random Forest | 94.27% | 92.94% | 95.41% | 94.16% |
| **XGBoost** | **95.98%** | **96.09%** | **95.58%** | **95.84%** |

The XGBoost model was selected as the final model for the prototype.

## 7. Project Structure

```text
Phishing-Website-Detection/
│
├── data/
│   └── Training Dataset.arff
│
├── models/
│   ├── xgboost_phishing_model.pkl
│   └── feature_names.json
│
├── notebooks/
│   └── phishing_detection.ipynb
│
├── screenshots/
│
├── src/
│   ├── app.py
│   └── feature_extractor.py
│
├── .gitignore
├── README.md
└── requirements.txt
```

## 8. How to Run

### Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Phishing-Website-Detection
```

### Create and activate a virtual environment

Windows:

```bash
python -m venv venv
venv\Scripts\activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Run the Streamlit application

```bash
python -m streamlit run src/app.py
```

The application will open in a browser.

## 9. Streamlit Application

The application accepts a website URL and extracts a set of URL/webpage characteristics before passing them to the trained XGBoost model.

The interface displays:

- Predicted class
- Model confidence
- Prediction probabilities
- Extracted feature values
- Model information

## 10. Limitations

- The original UCI dataset contains engineered features that are not all directly obtainable from a URL.
- Some live features require external services or information.
- The prototype uses neutral fallback values when certain external information is unavailable.
- Live URL predictions therefore may not have the same feature distribution as the training dataset.
- The reported 95.98% accuracy is the performance on the held-out test set used in this project and should not be interpreted as guaranteed real-world performance.
- The application is an academic prototype, not a production cybersecurity product.

## 11. Future Scope

- Use a dataset designed specifically for direct URL-based prediction.
- Improve live feature extraction and validation.
- Add robust DNS, WHOIS, certificate, and reputation checks.
- Evaluate the system on an independent external dataset.
- Add explainable-AI techniques for individual predictions.
- Deploy the application as a secure web service.

## 12. Author

**Aditya Ingle**

BE Computer Science & Engineering

Pankaj Laddhad Institute of Technology and Management Studies

