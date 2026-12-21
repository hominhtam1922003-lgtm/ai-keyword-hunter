# AI Keyword Hunter v19.0

Ứng dụng desktop Windows tối ưu cho PC GPU rời (~8GB VRAM) + 16GB RAM chạy Ollama cục bộ, tách pipeline I/O mạng khỏi GPU, tích hợp DNS-pinned SSRF guard, nén nội dung `zlib`, khử trùng theo thực thể (`SIMILAR_TEMPLATE`), audit trích dẫn từng câu và đóng gói `.exe` qua GitHub Actions.

## Cài đặt & chạy từ mã nguồn

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

## Các cờ dòng lệnh

- `python main.py --self-test --self-test-out self_test_report.json`: tự kiểm nghiệm offline (`< 5s`).
- `python main.py --replay-filter [--db-path path/to/hunter.db]`: chấm lại lọc chất lượng/khử trùng trên DB có sẵn mà không gọi mạng.

## Kiểm thử

```powershell
python -m pip check
python -m compileall -q main.py src tests
python -m unittest discover -s tests -v
```

## Lưu ý vận hành, pháp lý & giới hạn thực tế

- **Bản quyền & Robots:** luôn tôn trọng `robots.txt`, kiểm tra cột `license_hint` và `meta_robots` trước khi tái xuất bản nội dung. Ứng dụng chỉ phục vụ nghiên cứu/tổng hợp cá nhân.
- **DDGS / Search Provider:** `ddgs` có thể bị giới hạn tần suất hoặc thay đổi giao diện tìm kiếm bất ngờ; khuyến nghị bật SearXNG cục bộ hoặc nhập RSS/URL thủ công khi quét số lượng lớn.
- **LLM 7B cục bộ (Ollama):** mô hình ~7B vẫn có thể sinh sai số hoặc bỏ sót ngữ cảnh dài; luôn xem mục `Quality & Audit Footer` (`attribution_swaps`, `ungrounded_numbers`, `injection_flags`).
- **SSRF Pinning:** mặc định bật `strict_ssrf_pinning=true`. Chỉ tắt khi bạn chủ động dùng proxy nội bộ tin cậy.
- **Lưu trữ:** ưu tiên `{APP_DIR}/data/`, tự fallback về `%LOCALAPPDATA%\AIKeywordHunter\data` nếu thư mục cài đặt chỉ đọc.
- **Kiểm tra thủ công sau khi tải bản build từ GitHub Actions:** chạy `AIKeywordHunter.exe` trên máy Windows có Ollama đang bật, bấm **Kiểm tra Ollama**, **Benchmark nhanh model**, thử 1 từ khóa thật và kiểm tra file xuất trong `exports/`.
