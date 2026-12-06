# ML Antivirus (офлайн-первый, для Windows)

Простой антивирус на базе машинного обучения, работающий **полностью локально** — без внешних API-ключей, без регистрации и без отправки файлов куда-то в сеть. Собирается в один `.exe` файл, который запускается двойным кликом на Windows без установленного Python.

## Структура

```
antivirus-ml/
├── av_gui.py            # Точка входа для сборки .exe
├── av.spec              # Конфиг PyInstaller (сборка одного exe)
├── av                   # Entrypoint CLI (запуск через ./av)
├── requirements.txt     # Зависимости Python
├── .env.example         # Пример .env (только если захочешь VirusTotal)
├── .gitignore           # .env, данные, сборка исключены из гита
├── README.md
├── src/
│   ├── __init__.py      # Пакет
│   ├── config.py        # Конфиг (пути, пороги)
│   ├── features.py      # Извлечение признаков из файлов
│   ├── detector.py      # Детектор: сигнатуры + ML/эвристика (Windows PE)
│   ├── api_scanner.py   # Опциональная проверка VirusTotal (только если ключ задан)
│   ├── quarantine.py    # Карантин угроз
│   ├── obfuscate.py     # Обфускация строк (опционально)
│   └── cli.py           # CLI-интерфейс
│   └── gui.py           # Графическое меню (PyQt6)
├── scripts/
│   └── generate_training_data.py  # Генератор синтетических обучающих данных
├── data/                # Обучающие выборки (в .gitignore)
├── models/              # Обученные модели + база сигнатур signatures.json (в .gitignore)
└── quarantine/          # Карантин (в .gitignore)
```

## Быстрый старт (разработка, Linux)

```bash
cd /home/ulitka13/antivirus-ml

# 1. Виртуальное окружение
python3 -m venv .venv
source .venv/bin/activate

# 2. Зависимости
pip install -r requirements.txt

# 3. Генерируем обучающие данные и обучаем модель
python scripts/generate_training_data.py
python -m src.cli train data/training_samples.csv

# 4. CLI: сканирование (офлайн)
python -m src.cli scan подозрительный_файл.exe

# 5. GUI: графическое меню (PyQt6, современный Windows-стиль)

**Интерфейс:** боковое меню, карточки со статистикой, таблицы результатов с цветовой индикацией, тёмная тема. Запускается как самостоятельное приложение.

```
python -m src.gui
```

### Вкладки GUI:
- **Сканирование** — выбор файла/папки, порог угрозы, результаты с подсветкой
- **Карантин** — изоляция угроз, восстановление, удаление
- **Сигнатуры** — чёрный список хешей, импорт/экспорт JSON
- **Обучение** — обучение модели на CSV файле (`path,label`)
- **Лог** — всё, что делает программа

## Сборка standalone .exe для Windows (работает без Python)

**Важно:** `.exe` для Windows можно собрать только **на Windows** (или с кросскомпилятором mingw-w64, что сложно со scikit-learn). На Linux PyInstaller соберёт только Linux-бинарник.

**Linux-сборка (для теста):**
```bash
source .venv/bin/activate
pyinstaller av.spec --noconfirm
# Результат: dist/ML Antivirus (Linux ELF)
```

### На Windows:

```cmd
cd C:\путь\к\antivirus-ml

# 1. Виртуальное окружение
python -m venv .venv
.venv\Scripts\activate

# 2. Зависимости
pip install -r requirements.txt

# 3. Обучаем модель (один раз)
python scripts\generate_training_data.py
python -m src.cli train data\training_samples.csv

# 4. Собираем .exe
pyinstaller av.spec --noconfirm

# 5. Готовый .exe здесь:
dist\ML Antivirus.exe
```

Полученный `dist\ML Antivirus.exe` — это **однофайловое приложение**. Копируй его на любой Windows-компьютер — он запускается без Python, без установки библиотек, без интернета.

## Как защита работает (без ключей)

Уровень 1 — **сигнатуры** (`models/signatures.json`):
- Локальная база SHA-256 хешей известных угроз.
- Если хеш файла совпадает — файл помечается как угроза мгновенно.

Уровень 2 — **ML / эвристика**:
- Извлекаются признаки файла: размер, энтропия, подозрительные строки, расширение, PE-заголовок.
- `RandomForestClassifier` (scikit-learn) или встроенная эвристика оценивают вероятность угрозы.
- Всё считается на твоём компьютере, ничего не уходит в интернет.

## Управление сигнатурами (чёрный список)

Добавить файл в базу угроз вручную:

```python
from src.detector import MalwareDetector
d = MalwareDetector()
d.add_signature('путь/к/вредоносному/файлу.exe', 'Trojan.Generic', 'trojan')
```

После этого любой файл с таким же SHA-256 будет определять как угрозу автоматически.

## CLI

| Команда | Описание |
|---------|----------|
| `./av scan <путь>` | Сканировать файл или директорию (офлайн) |
| `./av scan <путь> --api` | Плюс проверка через VirusTotal (если ключ в .env) |
| `./av scan <путь> --quarantine` | Угрозы отправить в карантин |
| `./av train <csv>` | Обучить модель на выборке (path,label) |
| `./av quarantine list` | Список файлов в карантине |
| `./av quarantine restore <имя> [путь]` | Восстановить из карантина |

Коды выхода: `0` — чисто, `2` — найдены угрозы, `1` — ошибка.

## Про API-ключи

Внешний API (VirusTotal) **не требуется** для работы антивируса. Если решишь подключить — положи ключ в `.env` (файл в `.gitignore`, не попадёт в гит), установи `chmod 600 .env` и используй флаг `--api`. Основное детектирование остаётся локальным.

## Внимание

Это демонстрационный антивирус. Для реальной защиты используйте профессиональные решения.
