import asyncio
import os
import sys
from PySide6.QtCore import QThread, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from ._native import ScanCancelled, ScanProgress
from .config import load_env
from .orchestrator import analyze_target


class AnalysisWorker(QThread):
    result_ready = Signal(dict)
    error = Signal(str)
    cancelled = Signal()

    def __init__(
        self,
        file_path: str,
        progress: ScanProgress,
        rules_path: str | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.file_path = file_path
        self.progress = progress
        self.rules_path = rules_path

    def run(self) -> None:
        try:
            report = asyncio.run(
                analyze_target(self.file_path, self.progress, self.rules_path)
            )
        except ScanCancelled:
            self.cancelled.emit()
            return
        except Exception as exc:
            self.error.emit(f"{type(exc).__name__}: {exc}")
            return
        self.result_ready.emit(report)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ViPyrus - Hybrid Malware Analysis")
        self.resize(780, 580)
        self.setAcceptDrops(True)
        self._worker: AnalysisWorker | None = None
        self._progress: ScanProgress | None = None
        self._progress_timer = QTimer(self)
        self._progress_timer.setInterval(100)
        self._progress_timer.timeout.connect(self._update_progress)

        central = QWidget(self)
        layout = QVBoxLayout(central)

        title = QLabel("ViPyrus Hybrid Threat Analyzer")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        layout.addWidget(title)

        subtitle = QLabel(
            "Rust-native PE analysis, API capabilities, YARA-X rules, and "
            "MalwareBazaar reputation."
        )
        subtitle.setStyleSheet("color: #666;")
        layout.addWidget(subtitle)

        file_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Select or drag a file to analyze...")
        self.path_edit.setReadOnly(True)
        self.browse_button = QPushButton("Browse...")
        self.browse_button.clicked.connect(self.browse_file)
        file_row.addWidget(self.path_edit, 1)
        file_row.addWidget(self.browse_button)
        layout.addLayout(file_row)

        rules_row = QHBoxLayout()
        self.rules_edit = QLineEdit()
        self.rules_edit.setPlaceholderText(
            "Optional YARA rule file (bundled rules always run)"
        )
        self.rules_edit.setReadOnly(True)
        self.rules_button = QPushButton("YARA Rules...")
        self.rules_button.clicked.connect(self.browse_rules)
        self.rules_clear_button = QPushButton("Clear")
        self.rules_clear_button.clicked.connect(self.clear_rules)
        self.rules_edit.setText(os.environ.get("VIPYRUS_RULES_PATH", "").strip())
        rules_row.addWidget(self.rules_edit, 1)
        rules_row.addWidget(self.rules_button)
        rules_row.addWidget(self.rules_clear_button)
        layout.addLayout(rules_row)

        action_row = QHBoxLayout()
        self.analyze_button = QPushButton("Analyze")
        self.analyze_button.clicked.connect(self.start_analysis)
        self.analyze_button.setEnabled(False)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.clicked.connect(self.cancel_analysis)
        self.cancel_button.setEnabled(False)
        action_row.addStretch(1)
        action_row.addWidget(self.analyze_button)
        action_row.addWidget(self.cancel_button)
        layout.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["Property", "Value"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setWordWrap(True)
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(self.table, 1)

        self.setCentralWidget(central)
        self.statusBar().showMessage("Ready")

    def browse_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select file to analyze")
        if path:
            self.set_file(path)

    def set_file(self, path: str) -> None:
        self.path_edit.setText(path)
        self.analyze_button.setEnabled(os.path.isfile(path))
        self.statusBar().showMessage(f"Selected: {path}")

    def browse_rules(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select optional YARA rule file",
            filter="YARA rules (*.yar *.yara);;All files (*)",
        )
        if path:
            self.rules_edit.setText(path)

    def clear_rules(self) -> None:
        self.rules_edit.clear()

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if path and os.path.isfile(path):
                self.set_file(path)
                event.acceptProposedAction()

    def start_analysis(self) -> None:
        path = self.path_edit.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "No file", "Please choose a valid file first.")
            return

        rules_path = self.rules_edit.text().strip() or None
        if rules_path is not None and not os.path.exists(rules_path):
            QMessageBox.warning(
                self,
                "Invalid YARA rules",
                "The selected YARA rule path does not exist.",
            )
            return

        self.analyze_button.setEnabled(False)
        self.browse_button.setEnabled(False)
        self.rules_button.setEnabled(False)
        self.rules_clear_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setVisible(True)
        self.table.setRowCount(0)
        self.statusBar().showMessage(f"Analyzing {path}...")

        self._progress = ScanProgress()
        self._worker = AnalysisWorker(path, self._progress, rules_path, self)
        self._worker.result_ready.connect(self.on_result)
        self._worker.error.connect(self.on_error)
        self._worker.cancelled.connect(self.on_cancelled)
        self._worker.finished.connect(self.on_finished)
        self._progress_timer.start()
        self._worker.start()

    def on_result(self, report: dict) -> None:
        self._progress_timer.stop()
        static = report.get("static_analysis", {})
        cloud = report.get("cloud_intelligence", {})
        score = report.get("scoring", {})
        cloud_state = score.get("cloud_state") or "unknown"

        if cloud_state == "hit":
            reputation = (
                f'{cloud.get("signature", "Known malware")} '
                f'(reporter: {cloud.get("reporter", "N/A")})'
            )
        elif cloud_state == "offline":
            reputation = cloud.get("status", "Offline mode: lookup skipped")
        elif cloud_state == "error":
            reputation = f'Unavailable - {cloud.get("error", "unknown error")}'
        else:
            reputation = cloud.get("status", "No MalwareBazaar match")

        section_lines = []
        for section in static.get("sections", []):
            entropy = section.get("entropy")
            if entropy is None:
                entropy_text = "entropy unavailable"
            else:
                entropy_text = f"entropy {float(entropy):.2f}"
            anomalies = ", ".join(
                item.get("code", "anomaly")
                for item in section.get("anomalies", [])
            )
            suffix = f" [{anomalies}]" if anomalies else ""
            section_lines.append(f'{section.get("name", "?")}: {entropy_text}{suffix}')

        capability_lines = []
        for capability in static.get("capabilities", []):
            mitre = ", ".join(capability.get("mitre", []))
            suffix = f" [{mitre}]" if mitre else ""
            apis = ", ".join(capability.get("apis", []))
            capability_lines.append(
                f'{capability.get("category", "?")}{suffix}: {apis}'
            )

        yara_lines = []
        for match in static.get("yara_matches", []):
            yara_lines.append(
                f'{match.get("rule", "?")} ({match.get("severity", "unknown")}): '
                f'{match.get("description", "")}'
            )

        anomaly_lines = [
            anomaly.get("description", anomaly.get("code", "PE anomaly"))
            for anomaly in static.get("anomalies", [])
        ]
        evidence_lines = [
            f'+{item.get("points", 0)} {item.get("title", "Evidence")}: '
            f'{item.get("detail", "")}'
            for item in score.get("evidence", [])
        ]

        rows = [
            ("Verdict", score.get("verdict", "UNKNOWN")),
            ("Combined threat", f'{score.get("final_score", 0)}%'),
            ("Reason", score.get("verdict_reason", "")),
            ("Threat Intel Reputation", reputation),
            ("Whole-file entropy", f'{static.get("entropy", 0.0):.2f} / 8.0'),
            ("Packed/anomalous PE", "Yes" if static.get("packed") else "No"),
            ("PE anomalies", "\n".join(anomaly_lines) if anomaly_lines else "None"),
            (
                "Section entropy",
                "\n".join(section_lines) if section_lines else "No PE sections",
            ),
            (
                "API capabilities",
                "\n".join(capability_lines) if capability_lines else "None",
            ),
            (
                "YARA-X matches",
                "\n".join(yara_lines) if yara_lines else "None",
            ),
            (
                "Evidence breakdown",
                "\n".join(evidence_lines) if evidence_lines else "None",
            ),
            ("SHA-256", static.get("sha256", "")),
            ("File size", f'{static.get("file_size", 0):,} bytes'),
            ("PE file", "Yes" if static.get("is_pe") else "No"),
            ("64-bit", "Yes" if static.get("is_64bit") else "No"),
            (
                "Warnings",
                "\n".join(static.get("warnings", [])) or "None",
            ),
        ]

        self.table.setRowCount(len(rows))
        for row, (name, value) in enumerate(rows):
            self.table.setItem(row, 0, QTableWidgetItem(name))
            item = QTableWidgetItem(str(value))
            if name == "Verdict":
                item.setForeground(self._verdict_color(score.get("verdict", "")))
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            self.table.setItem(row, 1, item)

        self.table.resizeRowsToContents()
        self.statusBar().showMessage(
            f'Analysis complete - {score.get("final_score", 0)}% '
            f'[{score.get("verdict", "UNKNOWN")}]'
            f'  (cloud: {cloud_state})'
        )

        self.progress.setValue(100)

    @staticmethod
    def _verdict_color(verdict: str) -> QColor:
        if verdict == "MALICIOUS":
            return QColor("#c0392b")
        if verdict.startswith("SUSPICIOUS"):
            return QColor("#d68910")
        if verdict == "CLEAN":
            return QColor("#1e8449")
        if verdict == "UNKNOWN":
            return QColor("#7f8c8d")
        return QColor("#2c3e50")

    def on_error(self, message: str) -> None:
        self._progress_timer.stop()
        self.statusBar().showMessage("Analysis failed")
        QMessageBox.critical(self, "Analysis failed", message)

    def on_finished(self) -> None:
        self._progress_timer.stop()

        worker = self._worker
        self._worker = None
        self._progress = None

        if worker is not None:
            worker.deleteLater()

        self.progress.setVisible(False)
        self.cancel_button.setEnabled(False)
        self.browse_button.setEnabled(True)
        self.rules_button.setEnabled(True)
        self.rules_clear_button.setEnabled(True)
        self.analyze_button.setEnabled(os.path.isfile(self.path_edit.text().strip()))

    def _update_progress(self) -> None:
        if self._progress is None or self._worker is None:
            return

        percent = min(max(int(self._progress.percent), 0), 100)
        if percent > self.progress.value():
            self.progress.setValue(percent)
        phase = self._progress.phase
        self.statusBar().showMessage(f"Analyzing... {percent}% ({phase})")

    def cancel_analysis(self) -> None:
        if self._progress is None:
            return

        self._progress.cancel()
        self.cancel_button.setEnabled(False)
        self.statusBar().showMessage("Cancelling...")

    def on_cancelled(self) -> None:
        self._progress_timer.stop()
        self.statusBar().showMessage("Analysis cancelled")
        self.table.setRowCount(0)

    def closeEvent(self, event) -> None:
        if self._worker is not None and self._worker.isRunning():
            if self._progress is not None:
                self._progress.cancel()
            if not self._worker.wait(15000):
                QMessageBox.warning(
                    self,
                    "Scan still stopping",
                    "The scan is still shutting down. Please try closing again.",
                )
                event.ignore()
                return

        self._progress_timer.stop()
        event.accept()


def main() -> int:
    load_env()
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
