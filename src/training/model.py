"""The production model: TF-IDF words and source-to-sink features, then logistic regression."""
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, make_pipeline
from sklearn.preprocessing import FunctionTransformer, MaxAbsScaler

from src.data.source_sink import features


def flow_matrix(codes):
    return np.array([features(c) for c in codes])


def words_and_flow(C):
    words = TfidfVectorizer(token_pattern=r"[A-Za-z_]\w*|[^\s\w]", ngram_range=(1, 2), min_df=2, sublinear_tf=True)
    flow = make_pipeline(FunctionTransformer(flow_matrix), MaxAbsScaler())
    return make_pipeline(FeatureUnion([("words", words), ("flow", flow)]), LogisticRegression(class_weight="balanced", C=C, max_iter=2000))
