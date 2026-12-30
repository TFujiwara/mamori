import unittest
from unittest.mock import MagicMock, patch

from mamori.llm.base import Message
from mamori.llm.errors import NetworkError
from mamori.llm.ollama import OllamaLLM


class TestOllamaLLM(unittest.TestCase):
    def setUp(self):
        self.model_name = "mistral"
        self.base_url = "http://localhost:11434"
        self.llm = OllamaLLM(model=self.model_name, base_url=self.base_url)

    @patch("httpx.post")
    def test_chat_success(self, mock_post):
        # Simular respuesta exitosa de Ollama
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json.return_value = {
            "message": {"content": "Hola, soy un modelo local."},
            "prompt_eval_count": 10,
            "eval_count": 20
        }
        mock_post.return_value = mock_response

        messages = [Message(role="user", content="Hola")]
        result = self.llm.chat(messages)

        # Validar contenido
        self.assertEqual(result.text, "Hola, soy un modelo local.")
        self.assertEqual(result.tokens_used, 30)

        # Validar que la petición fue correcta
        mock_post.assert_called_once()
        args, _ = mock_post.call_args
        self.assertIn(f"{self.base_url}/api/chat", args[0])

    @patch("httpx.post")
    def test_chat_error_status(self, mock_post):
        # Simular error 500
        mock_response = MagicMock()
        mock_response.status = 500
        mock_post.return_value = mock_response

        messages = [Message(role="user", content="Hola")]
        # La implementación lanza NetworkError ante status != 200.
        with self.assertRaises(NetworkError):
            self.llm.chat(messages)

if __name__ == "__main__":
    unittest.main()
