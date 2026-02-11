#pragma once
#include <QWidget>

class QLineEdit;
class QTextEdit;
class QPushButton;
class QTabWidget;

class CryptoWidget : public QWidget
{
    Q_OBJECT
public:
    explicit CryptoWidget(QWidget *parent = nullptr);

private slots:
    void onEncrypt();
    void onDecrypt();

private:
    QTabWidget *m_tabs;

    /* 加密器页 */
    QTextEdit *m_keyPlainEdit;   // 输入 “密钥=明文” 列表
    QTextEdit *m_dictOutEdit;    // 输出 base64 字典
    QPushButton *m_encryptBtn;

    /* 解密器页 */
    QLineEdit *m_dictInEdit;     // 输入 base64 字典
    QLineEdit *m_keyInEdit;      // 输入密钥
    QTextEdit *m_plainOutEdit;   // 输出明文
    QPushButton *m_decryptBtn;
};
