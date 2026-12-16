#ifndef TSP_SERVER_H
#define TSP_SERVER_H

#include <QtCore/QObject>
#include <QtNetwork/QTcpServer>
#include <QPlainTextEdit>
#include <QSslCertificate>
#include <QSslKey>
#include <QSslSocket>


#include "js_bin.h"
#include "js_pkcs11.h"


class TSPServer : public QTcpServer
{
    Q_OBJECT

public:
    explicit TSPServer( QObject *parent = nullptr );
    ~TSPServer();

    int startServer( int nPort );
    void setLogEdit( QPlainTextEdit *pEdit );
    void setTSPCert( const BIN *pCert );
    void setTSPPriKey( const BIN *pPriKey, bool bP11 = false );
    void setTLS( const BIN *pCert, const BIN *pPriKey );
    void setAuthorization( const QString strUserID, const QString strPasswd );
    void setNonce( bool bVal );
    void setPIN( const QString strPIN );
    void setPKCS7( bool bVal );

public slots:
    int readReady();
    void onEncrypted();

    void onTLSReadyRead();
    void onTLSDisconnected();

private :
    enum State
    {
        WaitingHeader,
        WaitingBody
    };

    int procTSP( const BIN *pReq, BIN *pRsp );

private:
    void processBuffer();
    int parseHeader(const QByteArray &header);
    void resetState();
    void processTSP();

    void responseUnauthorized();

private:
    QPlainTextEdit* log_edit_;

    BIN tsp_cert_;
    BIN tsp_pri_key_;
    BIN tls_cert_;
    BIN tls_pri_key_;
    QTcpSocket *client_;
    QSslSocket *tls_client_;
    bool p11_;
    bool tls_;
    bool auth_;
    bool nonce_;
    bool pkcs7_;
    QString pin_;

    QString userid_;
    QString passwd_;

    QByteArray buffer_;
    State state_ = WaitingHeader;
    int content_len_ = 0;
    QString method_;
    QString path_;
    QString version_;

    QMap<QString, QString> headers_;
    QByteArray body_;

protected:
    void incomingConnection( qintptr socketDescriptor );

    void log( const QString strLog, QColor cr = QColor(0x00, 0x00, 0x00) );
    void elog( const QString strLog );
    bool isValidBasicAuth( const QString strAuth );
};

#endif // TSP_SERVER_H
