#include <QApplication>
#include "CryptoWidget.h"

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);
    CryptoWidget w;
    w.setWindowTitle("多重解密器");
    w.resize(600, 400);
    w.show();
    return a.exec();
}
