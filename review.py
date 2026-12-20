"""Local event viewer. One row per sourced observation; no inferred associations."""

import json
from datetime import date
from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QComboBox,
    QTableView,
    QAbstractItemView,
    QVBoxLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QPushButton,
)


class Rows(QAbstractTableModel):
    labels = [
        "Last / event UTC",
        "First UTC",
        "App / process",
        "Domain",
        "Hits",
        "Evidence",
    ]

    def __init__(self, items):
        super().__init__()
        self.items = items
        self.visible = items

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.visible)

    def columnCount(self, parent=QModelIndex()):
        return len(self.labels)

    def headerData(self, section, orientation, role):
        if role == Qt.DisplayRole:
            return (
                self.labels[section]
                if orientation == Qt.Horizontal
                else str(section + 1)
            )

    def data(self, index, role):
        if not index.isValid() or role not in (Qt.DisplayRole, Qt.ToolTipRole):
            return
        row = self.visible[index.row()]

        def stamp(k):
            return (row.get(k) or "")[:19].replace("T", " ") or "—"

        return [
            stamp("utc"),
            stamp("first_utc"),
            row.get("app") or "—",
            ", ".join(row.get("domains", [])) or "—",
            str(row["hits"]) if row.get("hits") is not None else "—",
            row.get("kind"),
        ][index.column()]


class Explorer(QDialog):
    def __init__(self, parent, folder):
        super().__init__(parent)
        self.setWindowTitle("TC2 • Historical evidence")
        self.resize(1150, 720)
        self.setStyleSheet(
            "QTableView{background:white;alternate-background-color:#f1f6f8;selection-background-color:#08695f;selection-color:white;border:1px solid #ccdbe1} QHeaderView::section{background:#153347;color:white;padding:7px;border:0}"
        )
        layout = QVBoxLayout(self)
        title = QLabel("Historical evidence")
        title.setStyleSheet("font-size:22px;font-weight:700")
        layout.addWidget(title)
        layout.addWidget(
            QLabel(
                "Times in UTC  •  Each row is a source record. Hits are reported by iOS. A dash means unavailable."
            )
        )
        row = QHBoxLayout()
        layout.addLayout(row)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search app, domain, provider, address or event")
        self.search.setClearButtonEnabled(True)
        row.addWidget(self.search, 1)
        self.kind = QComboBox()
        row.addWidget(self.kind)
        self.day = QLineEdit()
        self.day.setFixedWidth(185)
        self.day.setPlaceholderText("UTC date  YYYY-MM-DD")
        row.addWidget(self.day)
        self.table = QTableView()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        layout.addWidget(self.table, 1)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(195)
        layout.addWidget(self.details)
        exit = QPushButton("Back to reports")
        exit.clicked.connect(self.accept)
        layout.addWidget(exit)
        self.hits = {}
        self.model = Rows([])
        try:
            events = folder / "events.json"
            domains = folder / "domains.json"
            if events.is_symlink() or domains.is_symlink():
                raise ValueError("Symbolic links are not supported")
            self.hits = {
                r["domain"]: r["exact_stix_terms"]
                for r in json.loads(domains.read_text())
                if r["exact_stix_terms"]
            }
            self.model = Rows(json.loads(events.read_text()))
        except (OSError, ValueError, KeyError) as e:
            self.details.setPlainText(str(e))
            return
        self.kind.addItems(
            ["All sources", *sorted({str(r.get("kind")) for r in self.model.items})]
        )
        self.table.setModel(self.model)
        for i, width in enumerate([170, 170, 212, 230, 65, 190]):
            self.table.setColumnWidth(i, width)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.selectionModel().currentRowChanged.connect(self.detail)
        self.search.textChanged.connect(self.apply)
        self.kind.currentIndexChanged.connect(self.apply)
        self.day.textChanged.connect(self.apply)
        self.apply()

    def apply(self):
        q = self.search.text().strip().casefold()
        day = self.day.text().strip()
        if day:
            try:
                day = date.fromisoformat(day).isoformat()
            except ValueError:
                self.details.setPlainText(
                    "Use YYYY-MM-DD. The date filter has not been applied."
                )
                return
        results = []
        for item in self.model.items:
            if (
                self.kind.currentIndex()
                and str(item.get("kind")) != self.kind.currentText()
            ):
                continue
            if day and not any(
                (item.get(k) or "")[:10] == day for k in ("first_utc", "utc")
            ):
                continue
            if (
                q
                and q
                not in " ".join(
                    str(item.get(k, ""))
                    for k in (
                        "app",
                        "domains",
                        "detail",
                        "kind",
                        "attributes",
                        "source",
                    )
                ).casefold()
            ):
                continue
            results.append(item)
        self.model.beginResetModel()
        self.model.visible = results
        self.model.endResetModel()
        if results:
            self.table.selectRow(0)
        else:
            self.details.setPlainText(
                "No matching records. Clear the filters or review the source and scan coverage."
            )

    def detail(self, index, previous):
        if not index.isValid():
            return
        item = self.model.visible[index.row()]
        text = [str(item.get("detail")), str(item.get("source"))]
        if item.get("kind") == "App contact":
            text.append(
                "The date filter matches first or last contact. Individual hit times between those endpoints are unknown. Embedded content and background requests can cause contacts."
            )
        for host in item.get("domains", []):
            for hit in self.hits.get(host, []):
                text.append(
                    f"Review domain term • {host} • {hit['feed']} • {hit['id']}. Check the full pattern and dates in domains.json."
                )
        text.append(json.dumps(item, ensure_ascii=False, indent=2))
        self.details.setPlainText("\n".join(text))
