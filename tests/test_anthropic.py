import unittest
from unittest.mock import MagicMock, patch

from mamori.llm.anthropic import AnthropicLLM
from mamori.llm.base import Message
from mamori.llm.errors import NetworkError


class TestAnthropicLLM(unittest.TestCase):
    def setUp(self):
        self.model_name = "claude-sonnet-4-5"
        self.base_url = "https://api.anthropic.com"
        self.llm = AnthropicLLM(model=self.model_name, api_key="sk-test", base_url=self.base_url)

    @patch("httpx.post")
    def test_chat_success(self, mock_post):
        # Simular respuesta exitosa de Anthropic (bloques de contenido + usage).
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json.return_value = {
            "content": [
                {"type": "text", "text": "Hola, soy "},
                {"type": "tool_use", "id": "tu_1"},  # no text: se ignora
                {"type": "text", "text": "Claude."},
            ],
            "usage": {"input_tokens": 10, "output_tokens": 20},
        }
        mock_post.return_value = mock_response

        messages = [
            Message(role="system", content="Eres un analista."),
            Message(role="user", content="Hola"),
        ]
        result = self.llm.chat(messages)

        # Validar contenido: solo bloques de texto, concatenados en orden.
        self.assertEqual(result.text, "Hola, soy Claude.")
        self.assertEqual(result.tokens_used, 30)

        # Validar que la petición fue correcta.
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        self.assertEqual(args[0], f"{self.base_url}/v1/messages")
        self.assertEqual(kwargs["headers"]["x-api-key"], "sk-test")
        self.assertEqual(kwargs["headers"]["anthropic-version"], "2023-06-01")
        payload = kwargs["json"]
        self.assertEqual(payload["model"], self.model_name)
        self.assertEqual(payload["max_tokens"], 1024)
        self.assertFalse(payload["stream"])
        # Anthropic no acepta el rol system dentro de messages: va como
        # parámetro de primer nivel; user/assistant pasan tal cual.
        self.assertEqual(payload["system"], "Eres un analista.")
        self.assertEqual(payload["messages"], [{"role": "user", "content": "Hola"}])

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

    @patch("httpx.post")
    def test_chat_missing_content(self, mock_post):
        # 200 sin clave content: respuesta inesperada del backend.
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.json.return_value = {"error": "overloaded"}
        mock_post.return_value = mock_response

        with self.assertRaises(NetworkError):
            self.llm.chat([Message(role="user", content="Hola")])

    def test_split_messages(self):
        # system se une como parámetro de primer nivel; el resto pasa.
        messages = [
            Message(role="system", content="A"),
            Message(role="system", content="B"),
            Message(role="user", content="C"),
            Message(role="assistant", content="D"),
        ]
        system, rest = AnthropicLLM._split_messages(messages)
        self.assertEqual(system, "A\nB")
        self.assertEqual(
            rest,
            [
                {"role": "user", "content": "C"},
                {"role": "assistant", "content": "D"},
            ],
        )

    @patch("httpx.stream")
    def test_chat_stream(self, mock_stream):
        # SSE de Anthropic: solo los content_block_delta con text_delta
        # producen texto; el resto de eventos se ignoran.
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.iter_lines.return_value = iter(
            [
                'data: {"type": "message_start"}',
                'data: {"type": "content_block_start"}',
                'data: {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hola"}}',
                "",
                'data: {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "!"}}',
                'data: {"type": "content_block_delta", "delta": {"type": "signature_delta"}}',
                'data: {"type": "message_stop"}',
            ]
        )
        mock_cm = MagicMock()
        mock_cm.__enter__.return_value = mock_response
        mock_cm.__exit__.return_value = False
        mock_stream.return_value = mock_cm

        chunks = list(self.llm.chat_stream([Message(role="user", content="Hola")]))
        self.assertEqual(chunks, ["Hola", "!"])

    @patch("httpx.stream")
    def test_chat_stream_error_status(self, mock_stream):
        mock_response = MagicMock()
        mock_response.status = 429
        mock_cm = MagicMock()
        mock_cm.__enter__.return_value = mock_response
        mock_cm.__exit__.return_value = False
        mock_stream.return_value = mock_cm

        with self.assertRaises(NetworkError):
            list(self.llm.chat_stream([Message(role="user", content="Hola")]))


if __name__ == "__main__":
    unittest.main()
