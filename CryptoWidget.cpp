#include "CryptoWidget.h"
#include <QtWidgets>
#include <openssl/evp.h>
#include <openssl/md5.h>

constexpr int MAX_DICT_ENTRY = 1000;  // 最多 1000 对
constexpr int MAX_KEY_LEN  = 128;     // 密钥最大 128 字节
constexpr int MAX_PLAIN_LEN = 4096;   // 单条明文最大 4 KB

static QByteArray md16bytes(const QByteArray &in) {
    unsigned char md[MD5_DIGEST_LENGTH];
    MD5(reinterpret_cast<const unsigned char*>(in.constData()), in.size(), md);
    return QByteArray(reinterpret_cast<char*>(md), MD5_DIGEST_LENGTH);
}

static QByteArray aes128ecb_enc(const QByteArray &key16, const QByteArray &plain) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    QByteArray out(plain.size() + 16, 0);  // 预留块对齐
    int len = 0, total = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr,
                       reinterpret_cast<const unsigned char*>(key16.constData()), nullptr);
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()),
                      &len, reinterpret_cast<const unsigned char*>(plain.constData()), plain.size());
    total += len;
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + total, &len);
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    out.resize(total);
    return out;
}

static std::optional<QByteArray> aes128ecb_dec(const QByteArray &key16, const QByteArray &cipher) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    QByteArray out(cipher.size(), 0);
    int len = 0, total = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr,
                       reinterpret_cast<const unsigned char*>(key16.constData()), nullptr);
    EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()),
                      &len, reinterpret_cast<const unsigned char*>(cipher.constData()), cipher.size());
    total += len;
    int rc = EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + total, &len);
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    if (rc <= 0) return std::nullopt; // 解密失败
    out.resize(total);
    return out;
}

// 输入：QMap<QByteArray, QByteArray>  // key=16B MD5, value=AES ciphertext
// 输出：QByteArray
static QByteArray pack_dict(const QMap<QByteArray, QByteArray> &dict) {
    QByteArray buf;
    QDataStream ds(&buf, QIODevice::WriteOnly);
    ds.setByteOrder(QDataStream::LittleEndian);   // 明确小端

    const quint32 count = quint32(dict.size());
    ds << count;                                  // 4B 条目数

    /* 先写头部数组 */
    for (auto it = dict.begin(); it != dict.end(); ++it) {
        const QByteArray &md5  = it.key();        // 16B
        const QByteArray &cipher = it.value();
        ds << quint32(cipher.size());             // 4B + 16B
        ds.writeRawData(md5.constData(), md5.size());
    }
    /* 再写密文块 */
    for (auto it = dict.begin(); it != dict.end(); ++it)
        ds.writeRawData(it.value().constData(), it.value().size());

    return buf;
}

// 输入：QByteArray
// 输出：QMap<QByteArray, QByteArray> ；失败返回空 map
static std::optional<QMap<QByteArray, QByteArray>> unpack_dict(const QByteArray &packed) {
    if (packed.size() < 4) return std::nullopt; // 连条目数都不够

    QDataStream ds(packed);
    ds.setByteOrder(QDataStream::LittleEndian);
    quint32 count = 0;
    ds >> count;
    if (ds.status() != QDataStream::Ok || count == 0 || count > MAX_DICT_ENTRY)
        return std::nullopt;

    /* 先读头部 */
    struct Item {
        quint32 cipher_size;
        QByteArray md5;
    };
    QVector<Item> hdr;
    hdr.reserve(count);
    for (quint32 i = 0; i < count; ++i) {
        quint32 len;  QByteArray md(16, 0);
        ds >> len;
        if (ds.readRawData(md.data(), 16) != 16) return {};
        hdr.append({len, md});
    }

    /* 再读密文块 */
    QMap<QByteArray, QByteArray> dict;
    for (const Item &it : hdr) {
        QByteArray cipher(it.cipher_size, 0);
        if (ds.readRawData(cipher.data(), it.cipher_size) != it.cipher_size)
            return std::nullopt;
        dict.insert(it.md5, cipher);
    }
    return dict;
}

static std::optional<std::pair<QString, QString>> line_kv_split(const QString& s) {
    QString key;
    qsizetype start = 0;
    while (true) {
        auto index = s.indexOf('=', start);
        if (index <= 0) return std::nullopt;
        if (s[index - 1] == '\\') {
            key += QStringView(s).sliced(0, index - 1).sliced(start);
            key += '=';
            start = index + 1;
        } else {
            key += QStringView(s).sliced(0, index).sliced(start);
            auto value = s.sliced(index + 1);
            return std::pair{key.trimmed(), value.trimmed()};
        }
    }
}

/* ---------- UI ---------- */
CryptoWidget::CryptoWidget(QWidget *parent) : QWidget(parent) {
    m_tabs = new QTabWidget(this);

    /* 加密器页 */
    QWidget *encTab = new QWidget;
    m_keyPlainEdit = new QTextEdit;
    m_keyPlainEdit->setPlaceholderText("每行输入一对：密钥=明文");
    m_dictOutEdit  = new QTextEdit;
    m_dictOutEdit->setReadOnly(true);
    m_dictOutEdit->setPlaceholderText("生成的 base64 字典将出现在这里");
    m_encryptBtn   = new QPushButton("加密并生成字典");
    connect(m_encryptBtn, &QPushButton::clicked, this, &CryptoWidget::onEncrypt);

    QVBoxLayout *encLay = new QVBoxLayout(encTab);
    encLay->addWidget(new QLabel("键入 (密钥=明文) 列表，每行一个："));
    encLay->addWidget(m_keyPlainEdit);
    encLay->addWidget(new QLabel(
        "如果密钥中含有“=”，可以用“\\=”代替，明文中可以直接使用“=”。\n"
        "例如：密钥\\=有等号=明文=有等号\n"
        "解密时，无需转义等号，上面的例子在解密时只需输入“密钥=有等号”。"
    ));
    encLay->addWidget(m_encryptBtn);
    encLay->addWidget(new QLabel("输出字典（ base64 ）："));
    encLay->addWidget(m_dictOutEdit);

    /* 解密器页 */
    QWidget *decTab = new QWidget;
    m_dictInEdit  = new QLineEdit;
    m_dictInEdit->setPlaceholderText("粘贴 base64 字典");
    m_keyInEdit   = new QLineEdit;
    m_keyInEdit->setPlaceholderText("输入密钥");
    m_plainOutEdit = new QTextEdit;
    m_plainOutEdit->setReadOnly(true);
    m_decryptBtn   = new QPushButton("解密");
    connect(m_decryptBtn, &QPushButton::clicked, this, &CryptoWidget::onDecrypt);

    QFormLayout *decLay = new QFormLayout(decTab);
    decLay->addRow("字典(base64):", m_dictInEdit);
    decLay->addRow("密钥:", m_keyInEdit);
    decLay->addRow(m_decryptBtn);
    decLay->addRow("明文:", m_plainOutEdit);

    m_tabs->addTab(decTab, "解密器");
    m_tabs->addTab(encTab, "加密器");

    QVBoxLayout *mainLay = new QVBoxLayout(this);
    mainLay->addWidget(m_tabs);
}

void CryptoWidget::onEncrypt() {
    auto lines = m_keyPlainEdit->toPlainText().split('\n', Qt::SkipEmptyParts);
    if (lines.size() > MAX_DICT_ENTRY) {
        QMessageBox::warning(this, "提示", QString("最多支持 %1 对").arg(MAX_DICT_ENTRY));
        return;
    }
    QMap<QByteArray, QByteArray> dict;
    for (const auto &l : std::as_const(lines)) {
        auto kv = line_kv_split(l);
        if (!kv) continue;
        auto [key, value] = *kv;
        if (key.isEmpty() || value.isEmpty()) continue;
        if (key.size()  > MAX_KEY_LEN  || value.size() > MAX_PLAIN_LEN) continue;
        auto key_bytes = key.toUtf8();
        auto plain = value.toUtf8();
        auto md5k  = md16bytes(key_bytes);
        auto cipher = aes128ecb_enc(key_bytes.leftJustified(16, 0, true), plain);
        dict.insert(md5k, cipher);
    }
    auto packed = pack_dict(dict);
    m_dictOutEdit->setText(packed.toBase64());
}

void CryptoWidget::onDecrypt() {
    auto dict_b64 = m_dictInEdit->text().trimmed().toUtf8();
    auto packed = QByteArray::fromBase64(dict_b64);
    auto dict = unpack_dict(packed);
    if (!dict) {
        QMessageBox::warning(this, "错误", "字典格式错误");
        return;
    }
    auto key = m_keyInEdit->text().trimmed().toUtf8();
    if (key.isEmpty() || key.size() > MAX_KEY_LEN) {
        QMessageBox::warning(this, "错误", "密钥为空或过长");
        return;
    }
    auto md5k = md16bytes(key);
    if (!dict->contains(md5k)) {
        QMessageBox::information(this, "结果", "密钥无效（MD5 不在字典中）");
        return;
    }
    auto cipher = (*dict)[md5k];
    auto plain  = aes128ecb_dec(key.leftJustified(16, 0, true), cipher);
    if (!plain) {
        QMessageBox::information(this, "结果", "密钥无效（解密失败）");
        return;
    }
    m_plainOutEdit->setText(QString::fromUtf8(*plain));
}
