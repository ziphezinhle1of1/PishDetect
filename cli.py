"""
cli.py — Interactive front-end for the phishing detector in phishing_detector.py

Run it with:  python3 cli.py
"""

from phishing_detector import analyze_url, analyze_email, demo


def _read_multiline(prompt: str) -> str:
    print(prompt + " (end with a blank line):")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line == "":
            break
        lines.append(line)
    return "\n".join(lines)


def main() -> None:
    menu = """
=== Phishing Detector ===
  1. Check a URL
  2. Check an email
  3. Run built-in examples
  4. Quit
"""
    while True:
        print(menu)
        choice = input("Choose an option: ").strip()

        if choice == "1":
            url = input("Paste the URL: ").strip()
            if url:
                print("\n" + analyze_url(url).render())

        elif choice == "2":
            sender = input("From (e.g. 'Name <addr@domain>'): ").strip()
            subject = input("Subject: ").strip()
            reply_to = input("Reply-To (optional, Enter to skip): ").strip()
            atts = input("Attachment filenames, comma-separated (optional): ").strip()
            attachments = [a.strip() for a in atts.split(",") if a.strip()]
            body = _read_multiline("Body")
            print("\n" + analyze_email(sender, subject, body, reply_to, attachments).render())

        elif choice == "3":
            demo()

        elif choice == "4":
            print("Bye.")
            break

        else:
            print("Unknown option.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nBye.")
