"""
Synapse Shield - v0.6.2 The Micro-Brain (Pure NumPy Inference Engine)
Sıfır Bağımlılık (Zero-Dependency) prensibiyle 1D-CNN + Late Fusion
yapay zeka modelini çalıştırır. PyTorch veya TensorFlow gerektirmez.
"""

import itertools
import logging
import os

import numpy as np

logger = logging.getLogger("synapse_shield.models")

WEIGHTS_ENV = "SYNAPSE_WEIGHTS_PATH"
CNN_MODE_ENV = "SYNAPSE_CNN_MODE"
BUNDLED_WEIGHTS_PATH = os.path.join(os.path.dirname(__file__), "weights.npz")
# Eski sürümler (v0.7.9-v0.10.8) çalışma klasöründeki bu dosyayı örtük olarak yüklüyordu. Artık YÜKLENMEZ:
# aynı kurulum repo kökünden başka, Docker'dan başka model çalıştırıyordu (açık #40). Yalnızca uyarılır.
LEGACY_CWD_WEIGHTS_NAME = "synapse_weights.npz"

# CNN karar modu. "shadow" (varsayılan): olasılık hesaplanır (predict_raw) ama karara katkısı 0'dır.
# "enforce": ham olasılık karara girer (eski davranış). Gömülü ağırlık yalnızca sentetik gürültüyle eğitildi
# (scripts/train_sequence_ai.py); gerçek insan kayıtlarının yeniden oynatımında (research/human_sim/
# replay_sapimouse.py) insanları engellerken bilinen bot desenlerinde (bot_tpr.py) ek tespit sağlamadı.
# Kendi verinizle eğitip doğrulamadığınız bir ağırlık tek başına engelleme gerekçesi olmamalı.
CNN_MODES = ("shadow", "enforce")
DEFAULT_CNN_MODE = "shadow"

_warned_cwd_paths: set[str] = set()


def _warn_ignored_cwd_weights() -> None:
    cwd_path = os.path.abspath(os.path.join(os.getcwd(), LEGACY_CWD_WEIGHTS_NAME))
    if cwd_path in _warned_cwd_paths or not os.path.exists(cwd_path):
        return
    _warned_cwd_paths.add(cwd_path)
    logger.warning(
        "[Synapse Shield] Ignoring %s in the working directory: weights are no longer loaded implicitly from "
        "the current directory. Set %s=%s to use them. Loading the bundled weights instead.",
        LEGACY_CWD_WEIGHTS_NAME,
        WEIGHTS_ENV,
        cwd_path,
    )


def resolve_weights_path(weights_path=None) -> str:
    """Hangi ağırlık dosyasının yükleneceği; çalışma klasöründen bağımsızdır.

    Öncelik: (1) açık ``weights_path`` parametresi, (2) ``SYNAPSE_WEIGHTS_PATH`` ortam değişkeni,
    (3) paket içi ``weights.npz``. Açıkça seçilmiş bir yol yoksa ``FileNotFoundError`` (sessizce başka
    bir modele düşmek, yanlış modelin fark edilmeden çalışmasına yol açar).
    """
    if weights_path is not None:
        return os.fspath(weights_path)
    env_path = os.environ.get(WEIGHTS_ENV, "").strip()
    if env_path:
        if not os.path.exists(env_path):
            raise FileNotFoundError(f"[Synapse Shield] {WEIGHTS_ENV} points to a missing file: {env_path}")
        return env_path
    _warn_ignored_cwd_weights()
    return BUNDLED_WEIGHTS_PATH


def resolve_cnn_mode(mode=None) -> str:
    """CNN karar modu: parametre > ``SYNAPSE_CNN_MODE`` > ``shadow``. Geçersiz değer ``shadow`` olur (uyarıyla)."""
    raw = mode if mode is not None else os.environ.get(CNN_MODE_ENV, "")
    value = str(raw).strip().lower() or DEFAULT_CNN_MODE
    if value not in CNN_MODES:
        logger.warning("[Synapse Shield] Unknown %s=%r; using %r.", CNN_MODE_ENV, raw, DEFAULT_CNN_MODE)
        value = DEFAULT_CNN_MODE
    return value


class SynapseHybridModel:
    def __init__(self, weights_path=None, cnn_mode=None):
        weights_path = resolve_weights_path(weights_path)
        self.cnn_mode = resolve_cnn_mode(cnn_mode)

        if not os.path.exists(weights_path):
            raise FileNotFoundError(f"[Synapse Shield] Model weights not found at: {weights_path}")

        self.weights_path = weights_path

        # Belleğe Yükleme (Isınma / Warmup)
        # Sadece 1 kez okunur (~0.05s) - allow_pickle=False ile RCE saldırılarına karşı korunur
        with np.load(weights_path, allow_pickle=False) as data:
            self.conv_w = np.array(data["conv_w"])  # shape: (16, 5, 3)
            self.conv_b = np.array(data["conv_b"])  # shape: (16,)

            self.fc1_w = np.array(data["fc1_w"])  # shape: (24, 16)
            self.fc1_b = np.array(data["fc1_b"])  # shape: (16,)

            self.fc2_w = np.array(data["fc2_w"])  # shape: (16, 1)
            self.fc2_b = np.array(data["fc2_b"])  # shape: (1,)

            # Vektörel matris çarpımı için düzleştirilmiş ağırlıklar (5x+ hızlanma)
            self.conv_w_flat = np.ascontiguousarray(self.conv_w.reshape(16, 15), dtype=np.float32)  # shape: (16, 15)
            self.conv_b_col = np.ascontiguousarray(self.conv_b[:, None], dtype=np.float32)  # shape: (16, 1)
            self._fc1_w = np.ascontiguousarray(self.fc1_w, dtype=np.float32)
            self._fc1_b = np.ascontiguousarray(self.fc1_b, dtype=np.float32)
            self._fc2_w_1d = np.ascontiguousarray(self.fc2_w.ravel(), dtype=np.float32)
            self._fc2_b_scalar = np.float32(self.fc2_b.ravel()[0])

    def predict(self, mouse_tensor, static_vector) -> float:
        """Karara giren CNN olasılığı: ``enforce`` modunda ham olasılık, ``shadow`` modunda 0.0."""
        prob = self.predict_raw(mouse_tensor, static_vector)
        return prob if self.cnn_mode == "enforce" else 0.0

    @staticmethod
    def _coerce_mouse_array(mouse_tensor) -> np.ndarray:
        if isinstance(mouse_tensor, list) and len(mouse_tensor) == 60:
            row0 = mouse_tensor[0]
            if isinstance(row0, list) and len(row0) == 5 and all(isinstance(r, list) and len(r) == 5 for r in mouse_tensor):
                return np.fromiter(
                    itertools.chain.from_iterable(mouse_tensor),
                    dtype=np.float64,
                    count=300,
                ).reshape(60, 5)
        mouse = np.asarray(mouse_tensor, dtype=np.float64)
        if mouse.ndim == 3 and mouse.shape[0] == 1:
            mouse = mouse[0]
        return mouse

    def predict_raw(self, mouse_tensor, static_vector) -> float:
        """
        Kalibre edilmemiş ağ çıktısı (0.0-1.0); moddan bağımsız, gözlem ve ölçüm için.
        mouse_tensor: list of lists (60x5) or np.ndarray
        static_vector: list (8) or np.ndarray
        """
        mouse = self._coerce_mouse_array(mouse_tensor)
        valid_mouse = (mouse >= -1e7) & (mouse <= 1e7)
        if not valid_mouse.all():
            mouse = np.where(valid_mouse, mouse, 0.0)
        m_t = mouse.astype(np.float32).T  # (5, 60)

        static = np.asarray(static_vector, dtype=np.float64).ravel()
        valid_static = (static >= -1e7) & (static <= 1e7)
        if not valid_static.all():
            static = np.where(valid_static, static, 0.0)
        s32 = static.astype(np.float32)

        # 1. 1D Convolution (direct shifted window fill in (c, k) order, no np.pad/sliding_window_view)
        n_steps = m_t.shape[1]
        wf_t = np.empty((5, 3, n_steps), dtype=np.float32)
        wf_t[:, 0, 0] = 0.0
        wf_t[:, 0, 1:] = m_t[:, :-1]
        wf_t[:, 1, :] = m_t
        wf_t[:, 2, :-1] = m_t[:, 1:]
        wf_t[:, 2, -1] = 0.0

        c_out = np.dot(self.conv_w_flat, wf_t.reshape(15, n_steps))
        c_out += self.conv_b_col

        # 2. ReLU (in-place)
        np.maximum(c_out, 0.0, out=c_out)

        # 3. Global Max Pooling 1D + 4. Late Fusion (Concat into pre-sized 24-vec)
        merged = np.empty(24, dtype=np.float32)
        np.max(c_out, axis=1, out=merged[:16])
        merged[16:] = s32

        # 5. Fully Connected 1 + ReLU
        x = np.dot(merged, self._fc1_w)
        x += self._fc1_b
        np.maximum(x, 0.0, out=x)

        # 6. Fully Connected 2 + 7. Sigmoid
        logit = np.float32(np.dot(x, self._fc2_w_1d) + self._fc2_b_scalar)
        if logit > 50.0:
            logit = np.float32(50.0)
        elif logit < -50.0:
            logit = np.float32(-50.0)
        return float(1.0 / (1.0 + np.exp(-logit)))
