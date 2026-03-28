from google.genai import Client

client = Client(api_key="AIzaSyBcHgYZzOcWsUHeeR6aMqAhu1HG2mHCKtc")

response = client.models.generate_content(
    model="gemini-2.0-flash",
    contents="Explain network steganography in simple terms."
)

print(response.text)