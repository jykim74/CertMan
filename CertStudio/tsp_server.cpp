#include <QDebug>
#include <QtNetwork/QtNetwork>
#include <QSslCertificate>
#include <QSslKey>
#include <QSslSocket>

#include "tsp_server.h"
#include "man_applet.h"
#include "commons.h"

#include "js_http.h"
#include "js_tsp.h"
#include "db_mgr.h"
#include "tsp_rec.h"
#include "audit_rec.h"

TSPServer::TSPServer( QObject *parent ) :
    QTcpServer(parent)
{
    log_edit_ = nullptr;
    p11_ = false;
    tls_ = false;
    auth_ = false;
    nonce_ = false;
    pkcs7_ = false;

    memset( &tsp_cert_, 0x00, sizeof(BIN));
    memset( &tsp_pri_key_, 0x00, sizeof(BIN));
    memset( &tls_cert_, 0x00, sizeof(BIN));
    memset( &tls_pri_key_, 0x00, sizeof(BIN));

    client_ = nullptr;
    tls_client_ = nullptr;
}

TSPServer::~TSPServer()
{
    JS_BIN_reset( &tsp_cert_ );
    JS_BIN_reset( &tsp_pri_key_ );
    JS_BIN_reset( &tls_cert_ );
    JS_BIN_reset( &tls_pri_key_ );

    if( client_ ) client_->deleteLater();
    if( tls_client_ ) tls_client_->deleteLater();

    log( "TSP server stopped" );
}

void TSPServer::setLogEdit( QPlainTextEdit *pEdit )
{
    log_edit_ = pEdit;
}

void TSPServer::setTSPCert( const BIN *pCert )
{
    JS_BIN_reset( &tsp_cert_ );
    JS_BIN_copy( &tsp_cert_, pCert );
}

void TSPServer::setTSPPriKey( const BIN *pPriKey, bool bP11 )
{
    JS_BIN_reset( &tsp_pri_key_ );
    JS_BIN_copy( &tsp_pri_key_, pPriKey );
    p11_ = bP11;
}

void TSPServer::setTLS( const BIN *pCert, const BIN *pPriKey )
{
    tls_ = true;

    JS_BIN_reset( &tls_cert_ );
    JS_BIN_reset( &tls_pri_key_ );
    JS_BIN_copy( &tls_cert_, pCert );
    JS_BIN_copy( &tls_pri_key_, pPriKey );
}

void TSPServer::setAuthorization( const QString strUserID, const QString strPasswd )
{
    auth_ = true;
    userid_ = strUserID;
    passwd_ = strPasswd;
}

void TSPServer::setNonce( bool bVal )
{
    nonce_ = bVal;
}

void TSPServer::setPIN( const QString strPIN )
{
    pin_ = strPIN;
}

void TSPServer::setPKCS7( bool bVal )
{
    pkcs7_ = bVal;
}

int TSPServer::startServer( int nPort )
{
    if( !this->listen( QHostAddress::Any, nPort ) )
    {
        log( "Could not start server" );
        return JSR_ERR;
    }
    else
    {
        if( tls_ == true )
        {
            int nKeyType = JS_PKI_getCertKeyType( &tls_cert_ );
            int nPriType = -1;
            if( nKeyType == JS_PKI_KEY_TYPE_RSA )
                nPriType = QSsl::Rsa;
            else if( nKeyType == JS_PKI_KEY_TYPE_ECDSA )
                nPriType = QSsl::Ec;
            else if( nKeyType == JS_PKI_KEY_TYPE_DSA )
                nPriType = QSsl::Dsa;
            else
            {
                elog( QString( "Invalid TLS KeyAlgorithm: %1").arg( nKeyType ));
                log( "Could not start server" );
                return JSR_ERR;
            }

            log( QString( "TLS Listening to port: %1" ).arg( nPort ));
        }
        else
            log( QString( "Listening to port: %1" ).arg( nPort ));

        return JSR_OK;
    }
}

static ASN1_INTEGER *serialCallback( void *data )
{
    ASN1_INTEGER *pASerial = NULL;
    DBMgr *dbMgr = (DBMgr *)data;

    int nSerial = dbMgr->getNextVal( "TB_SERIAL" );
    if( nSerial <= 0 )
    {
        manApplet->elog( QString( "fail to get serial value: %1" ).arg( nSerial ));
        return NULL;
    }


    manApplet->log( QString( "Serial: %1" ).arg( nSerial ) );
    pASerial = ASN1_INTEGER_new();

    ASN1_INTEGER_set( pASerial, nSerial );

    return pASerial;
}

int TSPServer::procTSP( const BIN *pReq, BIN *pRsp )
{
    int     ret = 0;
    BIN     binMsg = {0,0};
    BIN     binNonce = {0,0};
    char    sHash[1024];
    char    sPolicy[1024];
    //    const char *pPath = "D:/data/tsaserial";
    BIN     binTST = {0,0};
    BIN     binP7 = {0,0};
    int64_t nSerial = -1;
    TSPRec  tspRec;
    AuditRec auditRec;

    char *pHexTSTInfo = NULL;
    char *pHexData = NULL;

    DBMgr   *dbMgr = manApplet->dbMgr();

    memset( sPolicy, 0x00, sizeof(sPolicy));

    ret = JS_TSP_decodeRequest( pReq, &binMsg, sHash, sPolicy, &binNonce );
    if( ret != 0 )
    {
        log( QString( "fail to decode tsp request(%1)" ).arg( JERR(ret) ));
        ret = JS_TSP_encodeFailResponse( JS_TS_STATUS_REJECTION, pRsp );

        goto end;
    }

    if( nonce_ == true )
    {
        if( binNonce.nLen <= 0 )
        {
            log( QString( "Nonce value is required" ) );
            ret = JS_TSP_encodeFailResponse( JS_TS_STATUS_REJECTION, pRsp );
            goto end;
        }
    }

    //    if( g_nMsgDump ) msgDump( 1, pReq );

    if( p11_ == true )
    {
        JP11_CTX    *pP11CTX = (JP11_CTX *)manApplet->P11CTX();
        int nSlotID = manApplet->settingsMgr()->slotIndex();

        if( pP11CTX == NULL )
        {
            log( QString("PKCS11 library was not loaded") );
            ret = JSR_HSM_NO_LOAD;
            goto end;
        }

        ret = getP11Session( pP11CTX, nSlotID, pin_ );
        if( ret != 0 )
        {
            log( QString( "Failed to fetch session: %1 ").arg( JERR(ret) ));
            JS_PKCS11_Logout( pP11CTX );
            JS_PKCS11_CloseSession( pP11CTX );
            ret = JSR_HSM_LOGIN_FAIL;
            goto end;
        }

        if( pkcs7_ == false )
        {
            ret = JS_TSP_encodeResponseCMSByP11(
                pReq, sHash, sPolicy, &tsp_cert_, &tsp_pri_key_, pP11CTX,
                (void (*)(void *))serialCallback, (void *)dbMgr,
                &nSerial, &binTST, &binP7, pRsp );
        }
        else
        {
            ret = JS_TSP_encodeResponseByP11(
                pReq, sHash, sPolicy, &tsp_cert_, &tsp_pri_key_, pP11CTX,
                (void (*)(void *))serialCallback, (void *)dbMgr,
                &nSerial, &binTST, &binP7, pRsp );
        }

        JS_PKCS11_Logout( pP11CTX );
        JS_PKCS11_CloseSession( pP11CTX );
    }
    else
    {
        if( pkcs7_ == false )
        {
            ret = JS_TSP_encodeResponseCMS(
                pReq, sHash, sPolicy, &tsp_cert_, &tsp_pri_key_,
                (void (*)(void *))serialCallback, dbMgr,
                &nSerial, &binTST, &binP7, pRsp );
        }
        else
        {
            ret = JS_TSP_encodeResponse(
                pReq, sHash, sPolicy, &tsp_cert_, &tsp_pri_key_,
                (void (*)(void *))serialCallback, dbMgr,
                &nSerial, &binTST, &binP7, pRsp );
        }
    }

    if( ret != 0 )
    {
        log( QString( "fail to encode tsp response(%1)" ).arg( JERR(ret) ) );
        ret = JS_TSP_encodeFailResponse( JS_TS_STATUS_REJECTION, pRsp );
        goto end;
    }
    else
    {
        //        if( g_nMsgDump ) msgDump( 0, pRsp );
    }

    JS_BIN_encodeHex( &binTST, &pHexTSTInfo );
    JS_BIN_encodeHex( &binP7, &pHexData );

    tspRec.setData( pHexData );
    tspRec.setRegTime( time(NULL ));
    tspRec.setSerial( nSerial );
    tspRec.setSrcHash( sHash );
    tspRec.setPolicy( sPolicy );
    tspRec.setTSTInfo( pHexTSTInfo );
    dbMgr->addTSPRec( tspRec );

    auditRec.setKind( JS_GEN_KIND_CERT_STUDIO );
    auditRec.setOperation( JS_GEN_OP_MAKE_TSP );
    dbMgr->addAuditRec( auditRec );

    log( "TSP success" );

end :
    JS_BIN_reset( &binMsg );
    JS_BIN_reset( &binNonce );
    JS_BIN_reset( &binTST );
    JS_BIN_reset( &binP7 );

    if( pHexTSTInfo ) JS_free( pHexTSTInfo );
    if( pHexData ) JS_free( pHexData );

    return ret;
}

int TSPServer::readReady()
{
    int ret = 0;

    BIN binReq = {0,0};
    BIN binRsp = {0,0};

    const char      *pMethod = NULL;
    headers_.clear();
    content_len_ = 0;

    QByteArray Line;
    QString strAuth;

    Line = client_->readLine();

    QList<QByteArray> first = Line.split( ' ' );
    if( first.size() >= 3 )
    {
        method_ = first[0];
        path_ = first[1];
        version_ = first[2];
    }

    while( 1 )
    {
        Line = client_->readLine();
        log( QString( "Line: %1" ).arg( Line.data() ));

        if( Line.length() <= 2 ) break;

        QByteArray l = Line.trimmed();
        int pos = l.indexOf( ':' );

        if( pos < 0 ) continue;

        QString key = QString::fromUtf8( l.left(pos) ).trimmed();
        QString value = QString::fromUtf8( l.mid(pos+1)).trimmed();

        headers_[key] = value;

        if( key.compare( "Content-Length", Qt::CaseInsensitive ) == 0 )
        {
            content_len_ = value.toInt();
        }

        if( key.compare( "Authorization", Qt::CaseInsensitive ) == 0 )
        {
            strAuth = value;
        }
    }

    if( content_len_ > 0 )
    {
        body_ = client_->readAll();
    }

    if( auth_ == true )
    {
        bool bAuth = isValidBasicAuth( strAuth );
        if( bAuth == false )
        {
            ret = -1;
            log( QString( "Authorization fail" ));
            responseUnauthorized();
            goto end;
        }
    }

    if( path_.compare( "/PING", Qt::CaseInsensitive ) == 0 )
    {
        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
    }
    else if( path_.compare( "/TSP", Qt::CaseInsensitive ) == 0 )
    {
        QByteArray rsp;

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        log( QString( "Contents: %1" ).arg( getHexString(&binReq)));

        ret = procTSP( &binReq, &binRsp );
        if( ret != 0 )
        {
            log( QString( "fail procTSP(%1)" ).arg(ret) );
            goto end;
        }

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
        log( QString( "Response: %1" ).arg( getHexString( &binRsp )));

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "accept: application/tsp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "content-type: application/tsp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "Content-Length: ";
        rsp += strLen;
        rsp += "\r\n";
        client_->write( rsp );

        if( binRsp.nLen > 0 )
        {
            rsp.setRawData( (const char *)binRsp.pVal, binRsp.nLen );
            client_->write( "\r\n" );
            client_->write( rsp );
        }

        client_->flush();
    }
    else
    {
        ret = -1;
        log( QString( "Invalid URL: %1" ).arg( path_ ) );
        goto end;
    }


end :
    client_->disconnectFromHost();
    client_->deleteLater();
    client_ = nullptr;

    JS_BIN_reset( &binReq );
    JS_BIN_reset( &binRsp );

    resetState();
    return ret;
}

void TSPServer::incomingConnection( qintptr  socketDescriptor )
{
    log( "Connecting..." );

    if( tls_ == true )
    {
        if( QSslSocket::supportsSsl() == false )
        {
            elog( "TLS is not supported." );
            return;
        }

        tls_client_ = new QSslSocket(this);

        if (!tls_client_->setSocketDescriptor(socketDescriptor))
        {
            delete tls_client_;
            return;
        }

        int nKeyType = JS_PKI_getCertKeyType( &tls_cert_ );
        int nPriType = -1;
        if( nKeyType == JS_PKI_KEY_TYPE_RSA )
            nPriType = QSsl::Rsa;
        else if( nKeyType == JS_PKI_KEY_TYPE_ECDSA )
            nPriType = QSsl::Ec;
        else if( nKeyType == JS_PKI_KEY_TYPE_DSA )
            nPriType = QSsl::Dsa;
        else
        {
            elog( QString( "Invalid TLS KeyAlgorithm: %1").arg( nKeyType ));
            return;
        }

        QByteArray der_cert = QByteArray( reinterpret_cast<const char *>(tls_cert_.pVal), tls_cert_.nLen );
        QSslCertificate cert( der_cert, QSsl::Der );

        QByteArray der_key = QByteArray( reinterpret_cast<const char *>(tls_pri_key_.pVal), tls_pri_key_.nLen );
        QSslKey key( der_key, (QSsl::KeyAlgorithm)nPriType, QSsl::Der );

        tls_client_->setLocalCertificate(cert);
        tls_client_->setPrivateKey(key);
        tls_client_->setPeerVerifyMode(QSslSocket::VerifyNone);

        connect(tls_client_, SIGNAL(encrypted()), this, SLOT(onEncrypted()));
        connect(tls_client_, &QSslSocket::readyRead, this, &TSPServer::onTLSReadyRead);
        connect(tls_client_, &QSslSocket::disconnected, this, &TSPServer::onTLSDisconnected);



        tls_client_->startServerEncryption();
    }
    else
    {
        client_ = new QTcpSocket;
        client_->setSocketDescriptor( socketDescriptor );

        connect( client_, &QTcpSocket::readyRead, this, &TSPServer::readReady );
    }
}

void TSPServer::onEncrypted()
{
    QSslSocket *socket = qobject_cast<QSslSocket *>(sender());

    qDebug() << "TLS Connected";
}

void TSPServer::onTLSReadyRead()
{
    buffer_ += tls_client_->readAll();

    processBuffer();
}

void TSPServer::onTLSDisconnected()
{
    tls_client_->deleteLater();
    tls_client_ = nullptr;

    resetState();
}

void TSPServer::processBuffer()
{
    int ret = 0;

    while( 1 )
    {
        if( state_ == WaitingHeader )
        {
            int pos = buffer_.indexOf( "\r\n\r\n" );
            if( pos < 0 ) return;

            QByteArray header = buffer_.left(pos);

            ret = parseHeader( header );
            if( ret == JSR_HTTP_UNAUTHORIZED )
            {
                responseUnauthorized();
                tls_client_->disconnectFromHost();
                return;
            }

            buffer_.remove(0, pos+4);

            if( content_len_ == 0 )
            {
                processTSP();
                tls_client_->disconnectFromHost();
                return;
            }

            state_ = WaitingBody;
        }

        if( state_ == WaitingBody )
        {
            if( buffer_.size() < content_len_ )
                return;

            body_ = buffer_.left( content_len_ );
            buffer_.remove( 0, content_len_ );
            processTSP();
            tls_client_->disconnectFromHost();

            return;
        }
    }
}

int TSPServer::parseHeader(const QByteArray &header)
{
    headers_.clear();
    content_len_ = 0;

    QList<QByteArray> lines = header.split( '\n' );
    QString strAuth;

    if( lines.isEmpty() ) return -1;

    QByteArray requestLine = lines.takeFirst().trimmed();
    QList<QByteArray> first = requestLine.split(' ');

    if( first.size() >= 3 )
    {
        method_ = first[0];
        path_ = first[1];
        version_ = first[2];
    }

    for( const QByteArray &line : lines )
    {
        QByteArray l = line.trimmed();
        int pos = l.indexOf( ':' );

        if( pos < 0 ) continue;

        QString key = QString::fromUtf8( l.left(pos) ).trimmed();
        QString value = QString::fromUtf8( l.mid(pos+1)).trimmed();

        headers_[key] = value;

        if( key.compare( "Content-Length", Qt::CaseInsensitive ) == 0 )
        {
            content_len_ = value.toInt();
        }

        if( key.compare( "Authorization", Qt::CaseInsensitive ) == 0 )
        {
            strAuth = value;
        }
    }

    if( auth_ == true )
    {
        bool bAuth = isValidBasicAuth( strAuth );
        if( bAuth == false )
        {
            log( QString( "Authorization fail" ));
            return JSR_HTTP_UNAUTHORIZED;
        }
    }

    return 0;
}

void TSPServer::resetState()
{
    state_ = WaitingHeader;
    content_len_ = 0;
    headers_.clear();
    body_.clear();
    method_.clear();
    path_.clear();
    version_.clear();
    buffer_.clear();
}

void TSPServer::processTSP()
{
    int ret = 0;
    const char      *pMethod = NULL;
    BIN binReq = {0,0};
    BIN binRsp = {0,0};

    if( strcasecmp( path_.toStdString().c_str(), "/PING" ) == 0 )
    {
        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
    }
    else if( strcasecmp( path_.toStdString().c_str(), "/TSP" ) == 0 )
    {
        QByteArray rsp;

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        log( QString( "Contents: %1" ).arg( getHexString(&binReq)));

        ret = procTSP( &binReq, &binRsp );
        if( ret != 0 )
        {
            log( QString( "fail procTSP(%1)" ).arg(ret) );
            goto end;
        }

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
//        log( QString( "Response: %1" ).arg( getHexString( &binRsp )));

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "accept: application/tsp-response";
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "content-type: application/tsp-response";
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "Content-Length: ";
        rsp += strLen;
        rsp += "\r\n";
        tls_client_->write( rsp );

        if( binRsp.nLen > 0 )
        {
            rsp.setRawData( (const char *)binRsp.pVal, binRsp.nLen );
            tls_client_->write( "\r\n" );
            tls_client_->write( rsp );
        }

        tls_client_->flush();
    }
    else
    {
        ret = -1;
        log( QString( "Invalid URL: %1" ).arg( path_ ) );
        goto end;
    }

end :
    JS_BIN_reset( &binReq );
    JS_BIN_reset( &binRsp );    
}

void TSPServer::log( const QString strLog, QColor cr )
{
    QDateTime date;
    date.setTime_t( time(NULL));
    QString strMsg;
    strMsg = QString( "[%1] %2\n" ).arg( date.toString("HH:mm:ss") ).arg( strLog );

    if( log_edit_ )
    {
        QTextCursor cursor = log_edit_->textCursor();

        QTextCharFormat format;
        format.setForeground( cr );
        cursor.mergeCharFormat(format);

        cursor.insertText( strMsg );

        log_edit_->setTextCursor( cursor );
        log_edit_->repaint();
    }
    else
    {
        qDebug() << strMsg;
    }
}

void TSPServer::elog( const QString strLog )
{
    log( strLog, QColor(0xFF,0x00,0x00));
}

bool TSPServer::isValidBasicAuth( const QString strAuth )
{
    char *pValue = NULL;

    QStringList strList = strAuth.split( " " );
    if( strList.size() < 2 ) return false;

    QString strMode = strList.at(0);
    QString strValue = strList.at(1);

    if( strMode.compare( "Basic", Qt::CaseInsensitive ) != 0 )
        return false;

    JS_BIN_decodeBase64Str( strValue.toStdString().c_str(), &pValue );

    if( pValue )
    {
        QString strData = pValue;
        QStringList valList;

        valList = strData.split( ":" );
        if( valList.size() < 2 )
        {
            JS_free( pValue );
            return false;
        }

        if( valList.at(0) == userid_ && valList.at(1) == passwd_ )
        {
            JS_free( pValue );
            return true;
        }

        JS_free( pValue );
    }

end :
    return false;
}

void TSPServer::responseUnauthorized()
{
    QDateTime dateTime;
    dateTime.setTime_t( time(NULL));

    QByteArray strRsp = "HTTP/1.0 401 Unauthorized\r\n";
    strRsp += QString( "Data: %1\r\n" ).arg( dateTime.toString());
    strRsp += "WWW-Authenticate: Berarer\r\n";

    if( tls_ == true )
    {
        tls_client_->write( strRsp );
        tls_client_->flush();
    }
    else
    {
        client_->write( strRsp );
        client_->flush();
    }
}
