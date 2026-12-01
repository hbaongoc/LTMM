# Assignment 02 – AES-128 Implementation in C

## 1. Giới thiệu

Bài tập thuộc học phần Lý thuyết mật mã, thực hiện xây dựng thuật toán mã hóa và giải mã AES-128 bằng ngôn ngữ lập trình C.

Thuật toán được xây dựng từ các phép toán cơ bản trên trường hữu hạn GF(2⁸), không sử dụng thư viện mật mã có sẵn. Chương trình hỗ trợ hai chế độ hoạt động CBC (Cipher Block Chaining) và CTR (Counter Mode), cho phép mã hóa và giải mã chuỗi văn bản có chiều dài bất kỳ.

## 2. Mục tiêu

- Xây dựng thuật toán AES-128 bằng C.
- Thực hiện các phép toán trên trường hữu hạn GF(2⁸).
- Xây dựng S-box và Inverse S-box.
- Thực hiện Key Expansion để sinh 11 khóa vòng.
- Xây dựng các phép biến đổi thuận và nghịch đảo của AES.
- Xây dựng các hàm mã hóa và giải mã độc lập.
- Triển khai hai chế độ CBC và CTR.
- Kiểm định kết quả bằng test vector trên lớp và test vector chuẩn.
- In các giá trị trung gian tại từng trạng thái của thuật toán.

## 3. Môi trường phát triển

| Thành phần | Công cụ |
|---|---|
| Ngôn ngữ | C |
| Tiêu chuẩn | C99 |
| Trình biên dịch | GCC |
| IDE | Visual Studio Code |
| Hệ điều hành | Windows 11 |
| Terminal | PowerShell |
| Quản lý mã nguồn | Git và GitHub |

## 4. Cấu trúc thư mục

```text
Assignment02_AES_C/
├── include/
│   ├── gf.h
│   ├── sbox.h
│   ├── transformations.h
│   ├── key_expansion.h
│   ├── aes.h
│   ├── padding.h
│   ├── cbc.h
│   └── ctr.h
├── src/
│   ├── gf.c
│   ├── sbox.c
│   ├── transformations.c
│   ├── key_expansion.c
│   ├── aes.c
│   ├── padding.c
│   ├── cbc.c
│   ├── ctr.c
│   └── main.c
├── tests/
│   ├── test_gf.c
│   ├── test_sbox.c
│   ├── test_transformations.c
│   ├── test_key_expansion.c
│   ├── test_aes.c
│   ├── test_padding.c
│   ├── test_cbc.c
│   └── test_ctr.c
├── results/
├── .gitignore
└── README.md
```

## 5. Các module chức năng

| Module | Chức năng |
|---|---|
| gf | Các phép toán cộng, nhân, lũy thừa và nghịch đảo trong GF(2⁸) |
| sbox | Sinh S-box và Inverse S-box |
| transformations | SubBytes, ShiftRows, MixColumns, AddRoundKey và các phép biến đổi nghịch đảo |
| key_expansion | Sinh các khóa vòng AES-128 |
| aes | Mã hóa và giải mã khối 128 bit |
| padding | Bổ sung và kiểm tra PKCS#7 Padding |
| cbc | Mã hóa và giải mã chế độ CBC |
| ctr | Mã hóa và giải mã chế độ CTR |
| main | Giao diện nhập dữ liệu và điều khiển chương trình |

## 6. Thuật toán AES-128

AES-128 sử dụng khối dữ liệu 128 bit, khóa 128 bit và thực hiện 10 vòng biến đổi.

### 6.1. Encryption

- Initial Round: AddRoundKey.
- Round 1–9: SubBytes, ShiftRows, MixColumns, AddRoundKey.
- Round 10: SubBytes, ShiftRows, AddRoundKey.

### 6.2. Decryption

- Initial Round: AddRoundKey với khóa vòng K10.
- Round 9–1: InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns.
- Final Round: InvShiftRows, InvSubBytes, AddRoundKey với K0.

### 6.3. Key Expansion

Khóa ban đầu có kích thước 16 byte được mở rộng thành 176 byte, tương ứng với 11 khóa vòng từ K0 đến K10.

Quá trình sinh khóa sử dụng RotWord, SubWord, Rcon và phép XOR.

## 7. Các chế độ mã hóa

### 7.1. CBC – Cipher Block Chaining

Mỗi khối bản rõ được XOR với khối bản mã trước đó trước khi đưa vào thuật toán AES.

```text
C0 = IV
Ci = AES_Encrypt(Pi XOR C(i-1), K)
Pi = AES_Decrypt(Ci, K) XOR C(i-1)
```

Chương trình sử dụng PKCS#7 Padding để xử lý dữ liệu không chia hết cho kích thước khối AES.

Các hàm chính:

```c
aes_cbc_encrypt();
aes_cbc_decrypt();
```

### 7.2. CTR – Counter Mode

CTR sử dụng thuật toán AES Encryption để mã hóa Counter và tạo Keystream.

```text
Si = AES_Encrypt(Counter_i, K)
Ci = Pi XOR Si
Pi = Ci XOR Si
```

Counter được biểu diễn dưới dạng số nguyên 128 bit theo thứ tự Big Endian và tăng sau mỗi khối.

CTR không cần Padding. Độ dài Ciphertext bằng độ dài Plaintext.

Các hàm chính:

```c
aes_ctr_encrypt();
aes_ctr_decrypt();
```

### 7.3. So sánh CBC và CTR

| Đặc điểm | CBC | CTR |
|---|---|---|
| Giá trị khởi tạo | IV | Counter |
| Padding | PKCS#7 | Không cần |
| Mã hóa | AES Encrypt | AES Encrypt |
| Giải mã | AES Decrypt | AES Encrypt |
| Độ dài Ciphertext | Bội số của 16 byte | Bằng Plaintext |
| Xử lý chuỗi chiều dài bất kỳ | Có | Có |

## 8. Test Vector

### 8.1. Test Vector trên lớp

```text
Plaintext  : 00000000000000000000000000001111
Key        : 00000000000000000000000000000000
Ciphertext : 442758DF6DDA9EDB6BF1468A17B93FE5
```

Test vector được sử dụng để đối chiếu kết quả mã hóa, giải mã và các trạng thái trung gian của thuật toán AES-128.

### 8.2. Test Vector AES-128 chuẩn

```text
Plaintext  : 00112233445566778899AABBCCDDEEFF
Key        : 000102030405060708090A0B0C0D0E0F
Ciphertext : 69C4E0D86A7B0430D8CDB78070B4C55A
```

### 8.3. Test Vector CBC

Test vector tham khảo từ NIST SP 800-38A.

```text
Key : 2B7E151628AED2A6ABF7158809CF4F3C
IV  : 000102030405060708090A0B0C0D0E0F
```

| Block | Plaintext | Expected Ciphertext |
|---|---|---|
| 1 | 6BC1BEE22E409F96E93D7E117393172A | 7649ABAC8119B246CEE98E9B12E9197D |
| 2 | AE2D8A571E03AC9C9EB76FAC45AF8E51 | 5086CB9B507219EE95DB113A917678B2 |
| 3 | 30C81C46A35CE411E5FBC1191A0A52EF | 73BED6B8E3C1743B7116E69E22229516 |
| 4 | F69F2445DF4F9B17AD2B417BE66C3710 | 3FF1CAA1681FAC09120ECA307586E1A7 |

Do chương trình sử dụng PKCS#7 Padding, kết quả mã hóa có thêm một khối Padding. Bốn khối đầu tiên được đối chiếu với test vector chuẩn.

### 8.4. Test Vector CTR

```text
Key             : 2B7E151628AED2A6ABF7158809CF4F3C
Initial Counter : F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF
```

| Block | Expected Ciphertext |
|---|---|
| 1 | 874D6191B620E3261BEF6864990DB6CE |
| 2 | 9806F66B7970FDFF8617187BB9FFFDFF |
| 3 | 5AE4DF3EDBD5D35E5B4F09020DB03EAB |
| 4 | 1E031DDA2FBE03D1792170A0F3009CEE |

Plaintext sử dụng giống test vector CBC.

## 9. Hướng dẫn biên dịch và chạy

Di chuyển vào thư mục bài tập:

```powershell
cd Assignment02_AES_C
```

Biên dịch chương trình:

```powershell
gcc -std=c99 -Wall -Wextra -Wpedantic -Iinclude src/gf.c src/sbox.c src/transformations.c src/key_expansion.c src/aes.c src/padding.c src/cbc.c src/ctr.c src/main.c -o aes128.exe
```

Chạy chương trình:

```powershell
.\aes128.exe
```

Giao diện chương trình:

```text
========================================
       AES-128 CRYPTOGRAPHY SYSTEM
========================================
1. AES-128 CBC Encryption
2. AES-128 CBC Decryption
3. AES-128 CTR Encryption
4. AES-128 CTR Decryption
5. CBC Encryption-Decryption Demo
6. CTR Encryption-Decryption Demo
0. Exit
========================================
Enter your choice:
```

Key, IV và Initial Counter được nhập dưới dạng chuỗi 32 ký tự HEX.

Chọn Trace bằng 1 để hiển thị toàn bộ trạng thái trung gian hoặc 0 để chỉ hiển thị kết quả chính.

## 10. Kiểm thử

Có thể biên dịch và chạy lại toàn bộ tám bộ kiểm thử bằng PowerShell từ thư mục bài tập:

```powershell
$core = @(
    "src/gf.c"
    "src/sbox.c"
    "src/transformations.c"
    "src/key_expansion.c"
    "src/aes.c"
    "src/padding.c"
    "src/cbc.c"
    "src/ctr.c"
)

$tests = Get-ChildItem tests/test_*.c

foreach ($test in $tests) {
    $exe = "$($test.BaseName).exe"

    gcc -std=c99 -Wall -Wextra -Wpedantic -Iinclude $core $test.FullName -o $exe

    if ($LASTEXITCODE -ne 0) {
        throw "Compilation failed: $($test.Name)"
    }

    & ".\$exe"

    if ($LASTEXITCODE -ne 0) {
        throw "Test failed: $($test.Name)"
    }
}
```

### Kết quả tổng hợp

| Test Suite | Kết quả |
|---|---|
| GF Arithmetic | PASS |
| S-box | PASS |
| Transformations | PASS |
| Key Expansion | PASS |
| AES-128 | PASS |
| PKCS#7 Padding | PASS |
| CBC Mode | PASS |
| CTR Mode | PASS |
| **Tổng cộng** | **8/8 PASS** |

## 11. Kết quả chạy chương trình

Các kết quả kiểm định được lưu trong thư mục `results/`.

| File | Nội dung |
|---|---|
| [gf_test_results.txt](results/gf_test_results.txt) | Kiểm định phép toán GF(2⁸) |
| [sbox_test_results.txt](results/sbox_test_results.txt) | S-box và Inverse S-box |
| [transformations_test_results.txt](results/transformations_test_results.txt) | Các phép biến đổi State |
| [key_expansion_test_results.txt](results/key_expansion_test_results.txt) | Các khóa vòng |
| [aes_encryption_test_results.txt](results/aes_encryption_test_results.txt) | Kiểm định AES Encryption |
| [aes_block_test_results.txt](results/aes_block_test_results.txt) | Mã hóa và giải mã khối |
| [aes_full_test_results.txt](results/aes_full_test_results.txt) | Tổng kiểm thử AES-128 |
| [padding_test_results.txt](results/padding_test_results.txt) | Kiểm thử PKCS#7 |
| [cbc_test_results.txt](results/cbc_test_results.txt) | Kiểm thử CBC |
| [ctr_test_results.txt](results/ctr_test_results.txt) | Kiểm thử CTR |
| [demo_cbc.txt](results/demo_cbc.txt) | Kết quả chạy chương trình CBC |
| [demo_ctr.txt](results/demo_ctr.txt) | Kết quả chạy chương trình CTR |
| [test_summary.txt](results/test_summary.txt) | Tổng hợp kết quả kiểm thử |

Các file kết quả bao gồm Plaintext, Key, Round Key, State, Counter, Keystream, Ciphertext và dữ liệu khôi phục sau giải mã tùy theo từng bộ kiểm thử.

## 12. Kết luận

Bài tập đã xây dựng thuật toán AES-128 bằng ngôn ngữ C, bao gồm các phép biến đổi thuận, nghịch đảo và quá trình sinh khóa vòng.

Chương trình hỗ trợ mã hóa và giải mã theo hai chế độ CBC và CTR, xử lý chuỗi văn bản có chiều dài động trong phạm vi bộ nhớ khả dụng.

Các bộ kiểm thử được thực hiện nhằm đối chiếu kết quả với test vector trên lớp, test vector chuẩn và kiểm tra khả năng khôi phục dữ liệu ban đầu.