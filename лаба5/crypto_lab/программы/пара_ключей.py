import sys
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ПАПКА_КЛЮЧЕЙ = Path(__file__).resolve().parent.parent / "секреты"
РАЗМЕР_КЛЮЧА = 2048  # учебный минимум; в реальных системах 3072+


def сгенерировать_пару():
    """Учебная пара RSA: 2048 бит, экспонента 65537."""
    закрытый = rsa.generate_private_key(
        public_exponent=65537,
        key_size=РАЗМЕР_КЛЮЧА,
    )
    открытый = закрытый.public_key()
    return закрытый, открытый


def сохранить_ключи(закрытый, открытый):
    """Закрытый ключ - в отдельную папку вне репозитория,
    открытый - можно куда угодно: он не секрет."""
    ПАПКА_КЛЮЧЕЙ.mkdir(exist_ok=True)
    путь_закрытого = ПАПКА_КЛЮЧЕЙ / "закрытый_учебный.pem"
    путь_открытого = ПАПКА_КЛЮЧЕЙ / "открытый_учебный.pem"
    путь_закрытого.write_bytes(закрытый.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    путь_открытого.write_bytes(открытый.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return путь_закрытого, путь_открытого


def показать_открытый(открытый):
    """Читаемые параметры открытого ключа (модуль урезан)."""
    числа = открытый.public_numbers()
    модуль = числа.n
    hex_модуля = format(модуль, "x")
    return ("RSA-" + str(РАЗМЕР_КЛЮЧА)
            + ", e=" + str(числа.e)
            + ", n=" + hex_модуля[:24] + "...("
            + str(модуль.bit_length()) + " бит)")


if __name__ == "__main__":
    print("=== Задание 5.1. Пара ключей RSA ===")
    закрытый, открытый = сгенерировать_пару()
    print("Сгенерирована учебная пара RSA.")
    print("Открытый ключ: " + показать_открытый(открытый))
    print("Закрытый ключ: " + str(закрытый.key_size) + " бит, "
          "содержимое НЕ выводится.")

    путь_закрытого, путь_открытого = сохранить_ключи(закрытый, открытый)
    print("")
    print("Закрытый ключ сохранён отдельно: " + str(путь_закрытого))
    print("  (папка 'секреты' закрыта .gitignore - в репозиторий не попадает)")
    print("Открытый ключ сохранён: " + str(путь_открытого))
    print("")
    проверка = открытый.public_numbers()
    закрытые_числа = закрытый.private_numbers()
    согласованы = (закрытые_числа.public_numbers.n == проверка.n
                   and закрытые_числа.public_numbers.e == проверка.e)
    print("Согласованность пары (n и e совпадают): " + str(согласованы))
    print("")
    print("Свойства пары:")
    print("  - открытый ключ можно публиковать: им ЗАШИФРОВЫВАЮТ")
    print("    и ПРОВЕРЯЮТ подпись, он не раскрывает закрытый;")
    print("  - закрытый ключ держится в секрете: им РАСШИФРОВЫВАЮТ")
    print("    и ПОДПИСЫВАЮТ;")
    print("  - из открытого ключа закрытый не вычисляется (задача")
    print("    факторизации модуля n на два простых p*q).")
    print("")
    print("Дисклеймер: ключи УЧЕБНЫЕ, для юридически значимых")
    print("документов не применяются: настоящая ЭП требует")
    print("сертифицированных средств и квалифицированной подписи.")
    print("Дата: " + datetime.now().strftime("%Y-%m-%d"))
