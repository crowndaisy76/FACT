import os
import sys
from langchain_community.chat_models import ChatOllama
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough


def load_context(filepath):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        print(f"[-] Error: {filepath} 파일을 찾을 수 없습니다.")
        return None


def build_local_rag_chain(context_text):
    model_name = os.getenv("OLLAMA_MODEL", "llama3")
    try:
        # 답변 일관성을 유지하기 위해 temperature를 0.0으로 고정
        llm = ChatOllama(model=model_name, temperature=0.0)
    except Exception:
        print("[-] Ollama 연결 실패. 로컬 Ollama 서버가 실행 중인지 확인하세요.")
        sys.exit(1)

    template = """당신은 침해사고 분석가입니다. 반드시 아래 제공된 [보고서] 내용만을 참고하여 한국어로 답하세요. 보고서에 없는 내용은 추측하지 마세요.

[보고서]
{context}

[질문]
{question}"""

    prompt = ChatPromptTemplate.from_template(template)

    return (
        {"context": lambda x: context_text, "question": RunnablePassthrough()}
        | prompt
        | llm
        | StrOutputParser()
    )


def start_chat(context_file="rag_context.txt"):
    print(f"[*] Loading context from {context_file}...")
    context = load_context(context_file)
    if not context:
        return

    print("[+] Context loaded. Connecting to local Ollama model...")
    rag_chain = build_local_rag_chain(context)

    print("\n" + "=" * 50)
    print("FACT Local Report Assistant (Ollama)")
    print("종료하려면 'quit' 또는 'exit'를 입력하세요.")
    print("=" * 50 + "\n")

    while True:
        try:
            user_input = input("\n[Analyst Query] > ")
            if user_input.lower() in ["quit", "exit"]:
                print("종료합니다.")
                break
            if not user_input.strip():
                continue

            print("\n[답변 생성 중...]")
            augmented_query = user_input + "\n\n(보고서에 근거해 한국어로 간결하게 요약해 주세요.)"

            print("-" * 50)
            for chunk in rag_chain.stream(augmented_query):
                print(chunk, end="", flush=True)
            print("\n" + "-" * 50)

        except KeyboardInterrupt:
            print("\n종료합니다.")
            break
        except Exception as e:
            print(f"\n[-] 오류 발생: {e}")


if __name__ == "__main__":
    target_context = sys.argv[1] if len(sys.argv) > 1 else "rag_context.txt"
    start_chat(target_context)
