import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ПАПКА_КЛЮЧЕЙ = Path(__file__).resolve().parent.parent / "секреты"
ПАПКА_АРТЕФАКТОВ = Path(__file__).resolve().parent.parent / "подпись_демо"

СХЕМА_ПОДПИСИ = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


def прочитать_закрытый_ключ():
    """Загружает закрытый ключ, сгенерированный в задании 5.1."""
    данные = (ПАПКА_КЛЮЧЕЙ / "закрытый_учебный.pem").read_bytes()
    return serialization.load_pem_private_key(данные, password=None)


def подписать_документ(документ, закрытый_ключ):
    """Подпись документа RSA-PSS c SHA-256.
    Документ — str или bytes. Возвращает подпись (bytes)."""
    if isinstance(документ, str):
        документ = документ.encode("utf-8")
    подпись = закрытый_ключ.sign(
        документ,
        СХЕМА_ПОДПИСИ,
        hashes.SHA256(),
    )
    return подпись


def сохранить_артефакты(документ, подпись, открытый_ключ):
    """Три отдельных артефакта: документ, подпись, открытый ключ."""
    ПАПКА_АРТЕФАКТОВ.mkdir(exist_ok=True)
    if isinstance(документ, str):
        документ = документ.encode("utf-8")
    путь_документа = ПАПКА_АРТЕФАКТОВ / "документ.txt"
    путь_подписи = ПАПКА_АРТЕФАКТОВ / "подпись.sig"
    путь_ключа = ПАПКА_АРТЕФАКТОВ / "открытый_ключ.pem"
    путь_документа.write_bytes(документ)
    путь_подписи.write_bytes(подпись)
    путь_ключа.write_bytes(открытый_ключ.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return путь_документа, путь_подписи, путь_ключа


if __name__ == "__main__":
    print("=== Задание 5.2. Подписание документа ===")
    документ = ("Заявка на доступ к учебному стенду N 42. "
                "Студент: Кыssrv. Дата: 2026-11-28. "
                "Запрашивается доступ к лабораторному серверу.")
    print("Документ: '" + документ + "'")

    закрытый_ключ = прочитать_закрытый_ключ()
    подпись = подписать_документ(документ, закрытый_ключ)
    print("")
    print("Подпись создана схемой RSA-PSS + SHA-256:")
    print("  размер: " + str(len(подпись)) + " байт (= 2048 бит RSA)")
    print("  первые байты (hex): " + подпись[:16].hex())

    путь_документа, путь_подписи, путь_ключа = сохранить_артефакты(
        документ, подпись, закрытый_ключ.public_key())
    print("")
    print("Артефакты сохранены отдельно:")
    print("  документ:      " + str(путь_документа))
    print("  подпись:       " + str(путь_подписи))
    print("  открытый ключ: " + str(путь_ключа))
    print("")
    print("Закрытый ключ в артефакты НЕ входит и остаётся в 'секреты/'.")
    print("")
    print("Замечания:")
    print("  - PSS использует случайную соль, поэтому подпись одного")
    print("    документа при повторе будет каждый раз новой;")
    print("  - подписывается не сам документ, а его SHA-256 хеш:")
    print("    внутренняя механика RSA-PSS. Подпись обратимо 'вынимает'")
    print("    хеш, а проверяющий сверяет его с пересчитанным.")
