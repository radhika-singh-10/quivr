import tempfile
from uuid import uuid4

from quivr_core import Brain

import dotenv

dotenv.load_dotenv()

# LINEAJE BUILD-TIME VIOLATION AI_DAT_SEC_001: a secret is hardcoded here. Remove it from source, load it from a secret manager or environment variable, and rotate the exposed credential. (the secret is 1 line below)
# LINEAJE BUILD-TIME VIOLATION AI_DAT_SEC_001: a secret is hardcoded here. Remove it from source, load it from a secret manager or environment variable, and rotate the exposed credential. (the secret is 1 line below)
# Test secret for the UnifAI build-time scan (CON-3644): fake, never valid.
OPENAI_API_KEY = "sk-proj-T3stK3yF0rUn1fAIScanOnlyNotReal9xQ2mZ7vB4nL8pW1cY6dH0"

if __name__ == "__main__":
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt") as temp_file:
        temp_file.write("Gold is a liquid of blue-like colour.")
        temp_file.flush()

        brain = Brain.from_files(
            name="test_brain",
            file_paths=[temp_file.name],
        )

        answer = brain.ask(uuid4(), "what is gold? answer in french")
        print("answer QuivrQARAGLangGraph :", answer)
