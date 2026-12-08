import csv
import io
import os
import tarfile
import tempfile
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from django.core.management.base import BaseCommand, CommandError

from spam_ml.email_content import extract_message_text


CORPORA = {
    "20030228_easy_ham.tar.bz2": "ham",
    "20030228_easy_ham_2.tar.bz2": "ham",
    "20030228_hard_ham.tar.bz2": "ham",
    "20030228_spam.tar.bz2": "spam",
    "20030228_spam_2.tar.bz2": "spam",
}
BASE_URL = "https://spamassassin.apache.org/old/publiccorpus/"
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024


class Command(BaseCommand):
    help = "Download the public SpamAssassin corpus and create a local CSV dataset."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output",
            default="data/spamassassin.csv",
            help="Destination CSV path (default: data/spamassassin.csv).",
        )

    def handle(self, *args, **options):
        output_path = Path(options["output"]).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="",
                dir=output_path.parent,
                prefix=f".{output_path.name}.",
                delete=False,
            ) as output_file:
                temporary_path = Path(output_file.name)
                writer = csv.DictWriter(output_file, fieldnames=["text", "label"])
                writer.writeheader()
                for archive_name, label in CORPORA.items():
                    url = BASE_URL + archive_name
                    self.stdout.write(f"Downloading {archive_name}...")
                    try:
                        with urlopen(url, timeout=60) as response:
                            archive_data = response.read(MAX_ARCHIVE_BYTES + 1)
                    except (OSError, URLError) as exc:
                        raise CommandError(f"Unable to download {url}: {exc}") from exc
                    if len(archive_data) > MAX_ARCHIVE_BYTES:
                        raise CommandError(
                            f"Archive exceeded the {MAX_ARCHIVE_BYTES} byte safety limit."
                        )
                    try:
                        with tarfile.open(
                            fileobj=io.BytesIO(archive_data), mode="r:bz2"
                        ) as archive:
                            for member in archive:
                                if not member.isfile() or Path(member.name).name.startswith(
                                    ("cmds", "README")
                                ):
                                    continue
                                stream = archive.extractfile(member)
                                if stream is None:
                                    continue
                                text = extract_message_text(stream.read())
                                if text.strip():
                                    writer.writerow({"text": text, "label": label})
                                    total += 1
                    except (tarfile.TarError, OSError, UnicodeError) as exc:
                        raise CommandError(
                            f"Invalid corpus archive {archive_name}: {exc}"
                        ) from exc
            if not total:
                raise CommandError("The downloaded corpus contained no readable email messages.")
            os.replace(temporary_path, output_path)
        finally:
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()
        self.stdout.write(self.style.SUCCESS(f"Wrote {total} emails to {output_path}"))
