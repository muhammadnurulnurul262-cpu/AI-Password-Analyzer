# AI-Password-Analyzer
A Python-based password strength analyzer that evaluates password security using pattern detection, character variety, and entropy calculation. Includes a secure random password generator to help users create strong and unpredictable passwords.


import random
import string
import re
import math

def check_password_strength(password):
    """
    Menganalisis kekuatan password dengan level detail.
    Mengembalikan: (status, skor, alasan, entropi)
    - status: "very weak", "weak", "medium", "strong"
    - skor: nilai dari 0-10 (semakin tinggi semakin kuat)
    - alasan: penjelasan singkat
    - entropi: perkiraan entropi dalam bit (semakin tinggi semakin sulit ditebak)
    """
    skor = 0
    alasan = []
    
    # Panjang minimal 8
    if len(password) >= 8:
        skor += 2
    else:
        alasan.append("Panjang kurang dari 8 karakter")
    
    # Variasi karakter
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)
    
    if has_lower:
        skor += 2
    else:
        alasan.append("Tidak ada huruf kecil")
    
    if has_upper:
        skor += 2
    else:
        alasan.append("Tidak ada huruf besar")
    
    if has_digit:
        skor += 2
    else:
        alasan.append("Tidak ada angka")
    
    if has_symbol:
        skor += 2
    else:
        alasan.append("Tidak ada simbol")
    
    # Deteksi pola umum dengan regex
    patterns = [
        r'(.)\1{3,}',  # Karakter berulang 4+ kali (aaaa)
        r'1234|2345|3456|4567|5678|6789|7890',  # Urutan angka ascending
        r'9876|8765|7654|6543|5432|4321|3210',  # Urutan angka descending
        r'abcd|bcde|cdef|defg|efgh|fghi|ghij|hijk|ijkl|jklm|klmn|lmno|mnop|nopq|opqr|pqrs|qrst|rstu|stuv|tuvw|uvwx|vwxy|wxyz',  # Urutan huruf ascending
        r'zyxw|yxwv|xwvu|wvut|vuts|utsr|tsrq|srqp|rqpo|qpon|ponm|onml|nmlk|mlkj|lkji|kjih|jihg|ihgf|hgfe|gfed|fedc|edcb|dcba|cbaz',  # Urutan huruf descending (case insensitive)
        r'password|qwerty|abc123|letmein|admin|root|user',  # Kata umum (case insensitive)
    ]
    
    for pattern in patterns:
        if re.search(pattern, password, re.IGNORECASE):
            skor -= 2
            alasan.append(f"Mengandung pola mudah ditebak: {pattern}")
            break  # Hentikan setelah satu pola ditemukan untuk efisiensi
    
    # Hitung entropi perkiraan
    # Perkiraan sederhana: log2(N^L) di mana N adalah ukuran alphabet berdasarkan variasi
    alphabet_size = 0
    if has_lower: alphabet_size += 26
    if has_upper: alphabet_size += 26
    if has_digit: alphabet_size += 10
    if has_symbol: alphabet_size += len(string.punctuation)
    if alphabet_size == 0: alphabet_size = 1  # Hindari log(0)
    entropi = len(password) * math.log2(alphabet_size) if len(password) > 0 else 0
    
    # Tentukan status berdasarkan skor
    if skor <= 3:
        status = "very weak"
    elif skor <= 5:
        status = "weak"
    elif skor <= 7:
        status = "medium"
    else:
        status = "strong"
    
    return status, skor, "; ".join(alasan) if alasan else "Password kuat", round(entropi, 2)

def generate_strong_password(length=None):
    """
    Menghasilkan password acak yang kuat.
    - length: panjang password (jika None, minta input user)
    """
    if length is None:
        try:
            length = int(input("Masukkan panjang password yang diinginkan (minimal 8): "))
            if length < 8:
                print("Panjang minimal 8, menggunakan 8.")
                length = 8
        except ValueError:
            print("Input tidak valid, menggunakan panjang default 12.")
            length = 12
    
    # Kombinasi karakter
    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    digits = string.digits
    symbols = string.punctuation
    
    # Pastikan ada minimal satu dari setiap jenis
    password = [
        random.choice(lower),
        random.choice(upper),
        random.choice(digits),
        random.choice(symbols)
    ]
    
    # Isi sisanya secara acak
    all_chars = lower + upper + digits + symbols
    password += random.choices(all_chars, k=length - 4)
    
    # Acak urutan
    random.shuffle(password)
    return ''.join(password)

# Contoh penggunaan
if __name__ == "__main__":
    test_password = input("Masukkan password untuk dianalisis: ")
    status, skor, alasan, entropi = check_password_strength(test_password)
    print(f"Status: {status}")
    print(f"Skor: {skor}/10")
    print(f"Entropi: {entropi} bit")
    print(f"Alasan: {alasan}")
    
    if status in ["very weak", "weak", "medium"]:
        print("Password ini lemah. Mari buat yang baru!")
        new_password = generate_strong_password()
        print(f"Saran password kuat: {new_password}")
        # Analisis password baru
        new_status, new_skor, new_alasan, new_entropi = check_password_strength(new_password)
        print(f"Analisis password baru - Status: {new_status}, Skor: {new_skor}/10, Entropi: {new_entropi} bit")
