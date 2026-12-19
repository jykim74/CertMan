#include <QDebug>
#include <QtNetwork/QtNetwork>
#include <QUrl>
#include <QDnsLookup>

#include "ocsp_server.h"
#include "man_applet.h"
#include "commons.h"

#include "js_http.h"
#include "js_cmp.h"
#include "js_cmp_srv.h"
#include "js_pkcs7.h"
#include "js_pki_ext.h"
#include "js_pki_tools.h"
#include "js_cmp_srv.h"
#include "js_pkcs11.h"
#include "js_pki.h"
#include "js_http.h"
#include "js_dns.h"
#include "js_net.h"
#include "js_cms.h"
#include "js_pkcs7.h"

#include "db_mgr.h"
#include "audit_rec.h"
#include "signer_rec.h"
#include "user_rec.h"
#include "commons.h"

#include "acme_object.h"
#include "acme_server.h"
#include "acme_stat.h"

const QString kChallHttp01 = "http-01";
const QString kChallDns01 = "dns-01";
const QString kChallTlsAlpn01 = "tls-alpn-01";

const QString ACMEErrString( AcmeError error )
{
    switch (error) {
    case AccountDoesNotExist: return "AccountDoesNotExist";
    case AlreadyRevoked: return "AlreadyRevoked";
    case BadCSR: return "BadCSR";
    case BadNonce: return "BadNonce";
    case BadPublicKey: return "BadPublicKey";
    case BadRevocationReason: return "BadRevocationReason";
    case BadSignatureAlgorithm: return "BadSignatureAlgorithm";
    case CAA: return "CAA";
    case Compound: return "Compound";
    case Connection: return "Connection";
    case DNS: return "DNS";
    case ExternalAccountRequired: return "ExternalAccountRequired";
    case IncorrectResponse: return "IncorrectResponse";
    case InvalidContact: return "InvalidContact";
    case Malformed: return "Malformed";
    case OrderNotReady: return "OrderNotReady";
    case RateLimited: return "RateLimited";
    case RejectedIdentifier: return "RejectedIdentifier";
    case ServerInternal: return "ServerInternal";
    case TLS: return "TLS";
    case Unauthorized: return "Unauthorized";
    case UnsupportedContact: return "UnsupportedContact";
    case UnsupportedIdentifier: return "UnsupportedIdentifier";
    case UserActionRequired: return "UserActionRequired";
    case UnknownError: return "UnknownError";
    default:
        return "UnknownError";
    }
}

int ACMEErrStatus( AcmeError error )
{
    int nStatus = 0;
    switch (error) {
    case BadCSR:
    case BadNonce:
    case Malformed:
    case AccountDoesNotExist:
    case AlreadyRevoked:
    case BadPublicKey:
    case BadRevocationReason:
    case BadSignatureAlgorithm:
    case CAA:
    case Compound:
    case Connection:
    case DNS:
    case ExternalAccountRequired:
    case IncorrectResponse:
    case InvalidContact:
    case OrderNotReady:
    case RateLimited:
    case RejectedIdentifier:
    case ServerInternal:
    case TLS:
    case Unauthorized:
    case UnsupportedContact:
    case UnsupportedIdentifier:
    case UserActionRequired:
    case UnknownError:
        nStatus = 400;
        break;

    default:
        nStatus = 500;
        break;
    }

    return nStatus;
}

const QString getACMEStatusName( ACMEStatus status )
{
    switch (status) {
    case ACME_STATUS_PENDING: return "pending";
    case ACME_STATUS_PROCESSING: return "processing";
    case ACME_STATUS_READY: return "ready";
    case ACME_STATUS_VALID: return "valid";
    case ACME_STATUS_INVALID: return "invalid";
    case ACME_STATUS_DEACTIVATED: return "deactivated";
    case ACME_STATUS_EXPIRED: return "expired";
    case ACME_STATUS_REVOKED: return "revoked";
    default:
        return "";
    }
}

ACMEServer::ACMEServer( QObject *parent ) :
    QTcpServer(parent)
{
    log_edit_ = nullptr;
    ca_num_ = -1;
    port_ = -1;
    p11_ = false;
    tls_ = false;
    chall_valid_ = false;
    est_auth_ = false;

    client_ = nullptr;
    tls_client_ = nullptr;

    param_list_ = nullptr;

    memset( &ca_cert_, 0x00, sizeof(BIN));
    memset( &ca_pri_key_, 0x00, sizeof(BIN));
    memset( &tls_cert_, 0x00, sizeof(BIN));
    memset( &tls_pri_key_, 0x00, sizeof(BIN));
}

ACMEServer::~ACMEServer()
{
    JS_BIN_reset( &ca_cert_ );
    JS_BIN_reset( &ca_pri_key_ );
    JS_BIN_reset( &tls_cert_ );
    JS_BIN_reset( &tls_pri_key_ );

    if( client_ ) client_->deleteLater();
    if( tls_client_ ) tls_client_->deleteLater();

    acme_stats_.clear();

    resetState();

    log( "ACME server stopped" );
}

void ACMEServer::setLogEdit( QPlainTextEdit *pEdit )
{
    log_edit_ = pEdit;
}

void ACMEServer::setCACert( const BIN *pCert )
{
    JS_BIN_reset( &ca_cert_ );
    JS_BIN_copy( &ca_cert_, pCert );
}

void ACMEServer::setCANum( int nNum )
{
    ca_num_ = nNum;
}

void ACMEServer::setProfileNum( int nNum )
{
    profile_num_ = nNum;
}

void ACMEServer::setCAPriKey( const BIN *pPriKey, bool bP11 )
{
    JS_BIN_reset( &ca_pri_key_ );
    JS_BIN_copy( &ca_pri_key_, pPriKey );
    p11_ = bP11;
}

void ACMEServer::setTLS( const BIN *pCert, const BIN *pPriKey )
{
    tls_ = true;

    JS_BIN_reset( &tls_cert_ );
    JS_BIN_reset( &tls_pri_key_ );
    JS_BIN_copy( &tls_cert_, pCert );
    JS_BIN_copy( &tls_pri_key_, pPriKey );
}

void ACMEServer::setChallValid( bool bVal )
{
    chall_valid_ = bVal;
}

void ACMEServer::setPIN( const QString strPIN )
{
    pin_ = strPIN;
}

void ACMEServer::setHTTP01( const QString strHTTP01 )
{
    http_01_ = strHTTP01;
}

void ACMEServer::setDNS01( const QString strDNS01 )
{
    dns_01_ = strDNS01;
}

void ACMEServer::setTLS_ALPN01( const QString strTLS_ALPN01 )
{
    tls_alpn_01_ = strTLS_ALPN01;
}

void ACMEServer::setESTAuthorization( const QString strUserID, const QString strPasswd )
{
    est_auth_ = true;
    est_userid_ = strUserID;
    est_passwd_ = strPasswd;
}

const QString ACMEServer::getNewNonce()
{
    QString strNonce;
    BIN binRand = {0,0};
    char *pNonce = NULL;

    JS_PKI_genRandom( 8, &binRand );
    JS_BIN_encodeBase64URL( &binRand, &pNonce );

    if( pNonce )
    {
        strNonce = pNonce;
        JS_free( pNonce );
    }

    JS_BIN_reset( &binRand );

    return strNonce;
}

bool ACMEServer::isValidBasicAuth( const QString strAuth )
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

        if( valList.at(0) == est_userid_ && valList.at(1) == est_passwd_ )
        {
            JS_free( pValue );
            return true;
        }

        JS_free( pValue );
    }

end :
    return false;
}

int ACMEServer::startServer( int nPort )
{
    if( !this->listen( QHostAddress::Any, nPort) )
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

        port_ = nPort;

        return JSR_OK;
    }
}

void ACMEServer::log( const QString strLog, QColor cr )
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

void ACMEServer::elog( const QString strLog )
{
    log( strLog, QColor(0xFF,0x00,0x00));
}

void ACMEServer::makeErrorRsp( int nStatus, QJsonObject& rspObj )
{
    QString strType;
    QString strDetail;

    switch (nStatus) {
    case 400:
        strType = "urn:ietf:params:acme:error:badNonce";
        strDetail = "JWS has no anti-replay nonce";
        break;

    case 405:
        strType = "JWS has no anti-replay nonce";
        strDetail = "JWS has no anti-replay nonce";
        break;

    default:
        strType = "System Error";
        strDetail = "Unknown error";
        break;
    }

    rspObj["type"] = strType;
    rspObj["detail"] = strDetail;
    rspObj["status"] = nStatus;
}

void ACMEServer::makeErrorJson( AcmeError error, const QString strDetail, QJsonObject& rspObj )
{
    QString strError = ACMEErrString( error );
    QString strType = QString( "urn:ietf:params:acme:error:%1" ).arg( strError );
    int nStatus = ACMEErrStatus( error );

    rspObj["type"] = strType;
    rspObj["detail"] = strDetail;
    rspObj["status"] = nStatus;
}

int ACMEServer::makeCert( const JIssueCertInfo *pIssueCertInfo, const JExtensionInfoList *pCSRExtInfoList, BIN *pCert )
{
    int ret = 0;

    DBMgr* dbMgr = manApplet->dbMgr();

    JExtensionInfoList  *pExtInfoList = NULL;
    JExtensionInfoList  *pNewExtInfoList = NULL;

    CertProfileRec profileRec;
    QList<ProfileExtRec> profileExtList;

    dbMgr->getCertProfileRec( profile_num_, profileRec );
    dbMgr->getCertProfileExtensionList( profile_num_, profileExtList );

    for( int i = 0; i < profileExtList.size(); i++ )
    {
        JExtensionInfo sExtInfo;
        ProfileExtRec profileExt = profileExtList.at(i);

        memset( &sExtInfo, 0x00, sizeof(sExtInfo));

        if( profileExt.getSN() == JS_PKI_ExtNameSKI )
        {
            BIN binPub = {0,0};
            BIN binPubKeyID = {0,0};

            JS_BIN_decodeHex(pIssueCertInfo->pPublicKey, &binPub);
            ret = JS_PKI_getKeyIdentifier( &binPub, &binPubKeyID );
            if( ret != 0 )
            {
                log( QString( "fail to get KeyIdentifier: %1").arg( ret ) );
                goto end;
            }

            profileExt.setValue( getHexString( &binPubKeyID ));
            JS_BIN_reset( &binPubKeyID );
        }
        else if( profileExt.getSN() == JS_PKI_ExtNameAKI )
        {
            char    sHexID[128];
            char    sHexSerial[128];
            char    sHexIssuer[1024];

            char    sBuf[2048];

            memset( sHexID, 0x00, sizeof(sHexID));
            memset( sHexSerial, 0x00, sizeof(sHexSerial));
            memset( sHexIssuer, 0x00, sizeof(sHexIssuer));
            memset( sBuf, 0x00, sizeof(sBuf));

            ret = JS_PKI_getAuthorityKeyIdentifier( &ca_cert_, sHexID, sHexSerial, sHexIssuer );
            if( ret != 0 )
            {
                log( QString( "fail to get AuthorityKeyIdentifier: %1").arg( ret ));
                goto end;
            }

            sprintf( sBuf, "KEYID$%s#ISSUER$%s#SERIAL$%s", sHexID, sHexIssuer, sHexSerial );
            profileExt.setValue( sBuf );
        }

        ret = transExtInfoFromDBRec( &sExtInfo, profileExt );
        if( ret == 0 )
            JS_PKI_addExtensionInfoList( &pExtInfoList, &sExtInfo );
        else
        {
            manApplet->elog( tr( "Invalid Extensions: %1").arg(JERR(ret)) );
        }
    }

    ret = JS_PKI_getExtensionUsageList( profileRec.getExtUsage(), pExtInfoList, pCSRExtInfoList, &pNewExtInfoList );
    if( ret != JSR_OK )
    {
        log( QString( "failed to getExtensionUsageList: %1").arg(ret));
        goto end;
    }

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

        ret = JS_PKI_makeCertificateByP11( 0, pIssueCertInfo, pNewExtInfoList, &ca_pri_key_, &ca_cert_, pP11CTX, pCert );

        JS_PKCS11_Logout( pP11CTX );
        JS_PKCS11_CloseSession( pP11CTX );
    }
    else
    {
        ret = JS_PKI_makeCertificate( 0, pIssueCertInfo, pNewExtInfoList, &ca_pri_key_, &ca_cert_, pCert );
    }

end :
    if( pExtInfoList ) JS_PKI_resetExtensionInfoList( &pExtInfoList );
    if( pNewExtInfoList ) JS_PKI_resetExtensionInfoList( &pNewExtInfoList );

    return ret;
}

int ACMEServer::issueCert( const BIN *pCSR, BIN *pCert )
{
    int ret = 0;

    DBMgr* dbMgr = manApplet->dbMgr();

    CertProfileRec profileRec;
    QList<ProfileExtRec> profileExtList;
    CertRec certRec;

    JCertInfo   sNewCertInfo;
    JExtensionInfoList *pCSRExtInfoList = NULL;

    dbMgr->getCertProfileRec( profile_num_, profileRec );
    dbMgr->getCertProfileExtensionList( profile_num_, profileExtList );

    time_t now_t = time(NULL);
    time_t notBefore = 0;
    time_t notAfter = 0;

    JReqInfo sReqInfo;
    char        sSerial[64];
    JIssueCertInfo sIssueCertInfo;
    int nSeq = -1;
    int nKeyType = -1;
    BIN binNewCert ={0,0};
    char        *pHexCert = NULL;
    BIN binPub = {0,0};
    BIN binKeyID = {0,0};

    memset( &sReqInfo, 0x00, sizeof(sReqInfo));
    memset( sSerial, 0x00, sizeof(sSerial));
    memset( &sIssueCertInfo, 0x00, sizeof(sIssueCertInfo));
    memset( &sNewCertInfo, 0x00, sizeof(sNewCertInfo));

    JS_PKI_getPeriod( profileRec.getNotBefore(),
                     profileRec.getNotAfter(),
                     now_t,
                     &notBefore,
                     &notAfter );

    ret = JS_PKI_getReqInfo( pCSR, &sReqInfo, 0, &pCSRExtInfoList );
    if( ret != 0 )
    {
        log( QString( "fail to parse request : %1" ).arg(ret ));
        goto end;
    }

    JS_BIN_decodeHex( sReqInfo.pPublicKey, &binPub );
    nKeyType = JS_PKI_getPubKeyType( &binPub );
    JS_PKI_getKeyIdentifier( &binPub, &binKeyID );

    nSeq = dbMgr->getNextVal( "TB_CERT" );
    sprintf( sSerial, "%d", nSeq );

    JS_PKI_setIssueCertInfo( &sIssueCertInfo,
                            profileRec.getVersion(),
                            sSerial,
                            profileRec.getHash().toStdString().c_str(),
                            sReqInfo.pSubjectDN,
                            notBefore,
                            notAfter,
                            nKeyType,
                            sReqInfo.pPublicKey );

    ret = makeCert( &sIssueCertInfo, pCSRExtInfoList, &binNewCert );

    if( ret != 0 )
    {
        log( QString( "fail to make certificate : %1").arg( ret ) );
        goto end;
    }

    JS_BIN_encodeHex( &binNewCert, &pHexCert );

    ret = JS_PKI_getCertInfo( &binNewCert, &sNewCertInfo, NULL );
    if( ret != 0 )
    {
        log( QString( "fail to get certificate information: %1" ).arg( ret ));
        goto end;
    }


    certRec.setNum( nSeq );
    certRec.setRegTime( now_t );
    certRec.setNotBefore( notBefore );
    certRec.setNotAfter( notAfter );
    certRec.setSignAlg( sNewCertInfo.pSignAlgorithm );
    certRec.setCert( getHexString( &binNewCert ));
    certRec.setIssuerNum( ca_num_ );
    certRec.setSubjectDN( sNewCertInfo.pSubjectName );
    certRec.setSerial( sNewCertInfo.pSerial );
    certRec.setDNHash( sNewCertInfo.pDNHash );
    certRec.setKeyHash( getHexString( &binKeyID) );

    dbMgr->addCertRec( certRec );
    JS_BIN_copy( pCert, &binNewCert );

end :
    JS_PKI_resetIssueCertInfo( &sIssueCertInfo );
    JS_PKI_resetReqInfo( &sReqInfo );
    JS_BIN_reset( &binNewCert );
    JS_PKI_resetCertInfo( &sNewCertInfo );
    if( pHexCert ) JS_free( pHexCert );
    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binKeyID );
    if( pCSRExtInfoList ) JS_PKI_resetExtensionInfoList( &pCSRExtInfoList );

    return ret;
}

void ACMEServer::responseUnauthorized()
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

int ACMEServer::procACME( const QString strMethod, const QString strPath, const BIN *pReq, QStringList& rspHeaders, BIN *pRsp )
{
    int ret = 0;
    QStringList listPath = strPath.split( "/" );
    int nSize = listPath.size();
    int nCmdPos = 0;
    bool bPost = false;

    if( nSize < 1 ) return JSR_ERR;

    QString strCmd;
    QString strID;

    for( int i=0; i < nSize; i++ )
    {
        QString strPart = listPath.at(i);

        if( strPart.compare( "ACME", Qt::CaseInsensitive ) == 0 )
        {
            if( (i+1) < nSize )
                strCmd = listPath.at( i+1 );

            if( (i+2) < nSize )
                strID = listPath.at( i+2 );

            break;
        }
    }

    QJsonDocument rspJDoc;
    QJsonObject rspJson;

    QJsonObject request;
    QByteArray rsp;
    ACMEObject acmeObj;
    QString strNonce;

    if( strMethod.compare( "POST", Qt::CaseInsensitive ) == 0 )
    {
        QByteArray data;
        data.setRawData( (const char *)pReq->pVal, pReq->nLen );
        acmeObj.setObjectFromJson( data.data() );

        strNonce = acmeObj.getNonce();

        if( strNonce != nonce_ )
        {
            elog( QString( "Nonce is wrong [ S:%1 C:%2 ]" ).arg( nonce_ ).arg( strNonce ) );
            makeErrorRsp( 400, rspJson );
            rspJDoc.setObject( rspJson );
            JS_BIN_set( pRsp, (unsigned char *)rspJDoc.toJson().data(), rspJDoc.toJson().length() );
            return JSR_OK;
        }

        QString strKID = acmeObj.getKID();
        ACMEStat acme_stat;

        int count = acme_stats_.count( strKID );
        if( count > 0 )
        {
            acme_stat = acme_stats_[strKID];
        }
        else
        {
            acme_stats_.insert( strKID, acme_stat );
        }

        acme_stat.setNonce( strNonce );
        bPost = true;
    }

    if( strCmd.compare( kACME_Directory, Qt::CaseInsensitive ) == 0 )
    {
        ret = runACME_Directory( rspJson );
    }
    else if( strCmd.compare( kACME_Location, Qt::CaseInsensitive ) == 0 && (bPost == true) )
    {
        ret = runACME_Location( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare( kACME_Account, Qt::CaseInsensitive ) == 0 && (bPost == true) )
    {
        ret = runACME_Account( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare(kACME_Order, Qt::CaseInsensitive ) == 0 )
    {
        ret = runACME_Order( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare(kACME_Orders, Qt::CaseInsensitive ) == 0 )
    {
        ret = runACME_Orders( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare(kACME_KeyChange, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_KeyChange( request, rspJson );
    }
    else if( strCmd.compare(kACME_NewAccount, Qt::CaseInsensitive ) == 0  && (bPost == true) )
    {
        ret = runACME_NewAccount( acmeObj, rspJson );
        QString strKID = acmeObj.getKID();
        QString strAccount = QString( "Location: %1" ).arg( strACME_URL( kACME_Account, strKID ) );

        rspHeaders.append( strAccount );
    }
    else if( strCmd.compare(kACME_NewNonce, Qt::CaseInsensitive ) == 0 )
    {
        nonce_ = getNewNonce();
        log( QString( "NewNonce: %1" ).arg( nonce_ ));
        QString strNonce = QString( "Replay-Nonce: %1" ).arg( nonce_);
        rspHeaders.append( strNonce );
    }
    else if( strCmd.compare(kACME_NewOrder, Qt::CaseInsensitive ) == 0 && (bPost == true) )
    {
        QString strOrderLink;
        ret = runACME_NewOrder( acmeObj, strOrderLink, rspJson );

        rspJDoc.setObject( rspJson );
        JS_BIN_set( pRsp, (unsigned char *)rspJDoc.toJson().data(), rspJDoc.toJson().length() );

        if( strOrderLink.length() > 0 )
        {
            QString strOrder = QString( "Location: %1" ).arg( strOrderLink );
            rspHeaders.append( strOrder );
        }
    }
    else if( strCmd.compare(kACME_RenewalInfo, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_RenewalInfo( request, rspJson );
    }
    else if( strCmd.compare(kACME_RevokeCert, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_RevokeCert( request, rspJson );
    }
    else if( strCmd.compare(kACME_NewAuthz, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_NewAuthz( request, rspJson );
    }
    else if( strCmd.compare(kACME_Finalize, Qt::CaseInsensitive ) == 0 )
    {
        ret = runACME_Finalize( acmeObj, rspJson );
    }
    else if( strCmd.compare(kACME_Certificate, Qt::CaseInsensitive ) == 0 )
    {
        BINList *pCertList = NULL;
        char *pPEMList = NULL;

        ret = runACME_Certificate( acmeObj, &pCertList );
        if( ret == JSR_OK )
        {
            ret = JS_BIN_encodePEMList( pCertList, &pPEMList );
            if( ret > 0 )
            {
                JS_BIN_set( pRsp, (unsigned char *)pPEMList, strlen(pPEMList));
                ret = JSR_OK;
            }
            else
            {
                elog( QString( "failed to make chain: %1").arg(ret));
                ret = JSR_ERR2;
            }

        }

        if( pCertList ) JS_BIN_resetList( &pCertList );
        return ret;
    }
    else if( strCmd.compare(kACME_Authorization, Qt::CaseInsensitive ) == 0 )
    {
        ret = runACME_Authorization( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare(kACME_Challenge, Qt::CaseInsensitive ) == 0 )
    {
        QString strURL = acmeObj.getProtected()["url"].toString();
        QUrl url( strURL );

        if( strPath.compare( url.path(), Qt::CaseInsensitive ) != 0 )
        {
            elog( QString( "URL does not match [%1]").arg( url.path() ));
            return JSR_ERR2;
        }

        ret = runACME_Challenge( acmeObj, strID, rspJson );
    }
    else if( strCmd.compare(kACME_Deactivate, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_Deactivate( request, rspJson );
    }
    else if( strCmd.compare(kACME_UpdateAccount, Qt::CaseInsensitive ) == 0 )
    {
        rsp.setRawData( (const char *)pReq->pVal, pReq->nLen );
        rspJDoc = QJsonDocument::fromJson( rsp );
        request = rspJDoc.object();

        ret = runACME_UpdateAccount( request, rspJson );
    }
    else
    {
        elog( QString( "Invalid ACME Path: %1" ).arg( strCmd ));
        makeErrorRsp( 405, rspJson );
        ret = JSR_OK;
    }

    rspJDoc.setObject( rspJson );
    JS_BIN_set( pRsp, (unsigned char *)rspJDoc.toJson().data(), rspJDoc.toJson().length() );

    return ret;
}

int ACMEServer::procEST( const char *pPath, const BIN *pReq, BIN *pRsp )
{
    int ret = 0;
    QString strPath;
    DBMgr* dbMgr = manApplet->dbMgr();

    if( pPath == NULL ) return JSR_ERR;

    strPath = pPath;

    if( strPath.contains( kEST_CACerts ) == true )
        ret = runEST_CACerts( pRsp );
    else if( strPath.contains( kEST_SimpleEnroll ) == true  )
        ret = runEST_SimpleEnroll( pReq, pRsp );
    else if( strPath.contains( kEST_SimpleReenroll ) == true )
        ret = runEST_SimpleReenroll( pReq, pRsp );
    else if( strPath.contains( kEST_CSRAttrs ) == true )
        ret = runEST_CSRAttrs( pRsp );
    else
    {
        elog( QString( "Not supported path: %1").arg( pPath ));
    }


end :
    return ret;
}

int ACMEServer::readReady()
{
    int ret = 0;

    BIN binReq = {0,0};
    BIN binRsp = {0,0};

    const char *pMethod = NULL;

    headers_.clear();
    content_len_ = 0;

    QByteArray Line;
    QString strAuth;

    Line = client_->readLine();

    QList<QByteArray> first = Line.split( ' ' );
    if( first.size() >= 3 )
    {
        int nType = -1;
        char *pPath = NULL;

        method_ = first[0];
        path_ = first[1];
        version_ = first[2];

        JS_HTTP_getMethodPath( Line.data(), &nType, &pPath, &param_list_ );
        if( pPath ) JS_free( pPath );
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

    if( path_.compare( "/PING", Qt::CaseInsensitive ) == 0 )
    {
        JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
    }
    else if( path_.contains( "/EST" ) == true )
    {
        QByteArray rsp;

        if( est_auth_ == true )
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

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        ret = procEST( path_.toStdString().c_str(), &binReq, &binRsp );
        if( ret != 0 )
        {
            elog( QString( "fail procEST(%1)" ).arg( JERR(ret)) );
            goto end;
        }

        log( "ProcEST OK" );

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "accept: application/cmp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "content-type: application/cmp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "Content-Length: ";
        rsp += strLen;
        rsp += "\r\n";
        client_->write( rsp );

        if( binRsp.nLen > 0 )
        {
            rsp.setRawData( (const char *)binRsp.pVal, binRsp.nLen );
            log( QString( "Rsp: %1").arg( rsp.data() ));
            client_->write( "\r\n" );
            client_->write( rsp );
        }

        client_->flush();
    }
    else if( path_.contains( "/ACME" ) == true )
    {
        QByteArray rsp;
        QStringList rspHeaders;

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        log( QString( "Body: %1" ).arg( body_.data() ));

        ret = procACME( method_, path_, &binReq, rspHeaders, &binRsp );
        if( ret != 0 )
        {
            elog( QString( "fail procCMP(%1)" ).arg( JERR(ret)) );
            goto end;
        }

        log( "ProcACME OK" );

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "accept: application/cmp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "content-type: application/cmp-response";
        rsp += "\r\n";
        client_->write( rsp );

        rsp = "Content-Length: ";
        rsp += strLen;
        rsp += "\r\n";
        client_->write( rsp );

        for( int i = 0; i < rspHeaders.size(); i++ )
        {
            QString strHeader = rspHeaders.at( i );
            rsp = strHeader.toUtf8();
            rsp += "\r\n";
            client_->write( rsp );
        }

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
        log( QString( "Invalid URL: %1" ).arg(path_) );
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

void ACMEServer::onEncrypted()
{
    QSslSocket *socket = qobject_cast<QSslSocket *>(sender());

    qDebug() << "TLS Connected";
}

void ACMEServer::onTLSReadyRead()
{
    buffer_ += tls_client_->readAll();

    processBuffer();
}

void ACMEServer::onTLSDisconnected()
{
    tls_client_->deleteLater();
    tls_client_ = nullptr;

    resetState();
}

void ACMEServer::incomingConnection( qintptr  socketDescriptor )
{
    log( "Connecting..." );


    if( nonce_.length() < 1 )
    {
        nonce_ = getNewNonce();
    }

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

        QByteArray der_cert = QByteArray( (const char *)tls_cert_.pVal, tls_cert_.nLen );
        QSslCertificate cert( der_cert, QSsl::Der );

        QByteArray der_key = QByteArray( (const char *)tls_pri_key_.pVal, tls_pri_key_.nLen );
        QSslKey key( der_key, (QSsl::KeyAlgorithm)nPriType, QSsl::Der );

        tls_client_->setLocalCertificate(cert);
        tls_client_->setPrivateKey(key);
        tls_client_->setPeerVerifyMode(QSslSocket::VerifyNone);

        connect(tls_client_, SIGNAL(encrypted()), this, SLOT(onEncrypted()));
        connect(tls_client_, &QSslSocket::readyRead, this, &ACMEServer::onTLSReadyRead);
        connect(tls_client_, &QSslSocket::disconnected, this, &ACMEServer::onTLSDisconnected);

        tls_client_->startServerEncryption();
    }
    else
    {
        client_ = new QTcpSocket;
        client_->setSocketDescriptor( socketDescriptor );

        connect( client_, &QTcpSocket::readyRead, this, &ACMEServer::readReady );
    }
}

void ACMEServer::processBuffer()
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
                processACME();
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
            processACME();

            tls_client_->disconnectFromHost();

            return;
        }
    }
}

int ACMEServer::parseHeader(const QByteArray &header)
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
        char *pPath = NULL;
        int nType = -1;
        method_ = first[0];
        path_ = first[1];
        version_ = first[2];

        JS_HTTP_getMethodPath( requestLine.data(), &nType, &pPath, &param_list_ );
        if( pPath ) JS_free( pPath );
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

    if( path_.contains( "/EST", Qt::CaseInsensitive ) == true && est_auth_ == true )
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

void ACMEServer::resetState()
{
    state_ = WaitingHeader;
    content_len_ = 0;
    headers_.clear();
    body_.clear();
    method_.clear();
    path_.clear();
    version_.clear();
    buffer_.clear();

    if( param_list_ ) JS_UTIL_resetNameValList( &param_list_ );
}

void ACMEServer::processACME()
{
    int ret = 0;

    BIN binReq = {0,0};
    BIN binRsp = {0,0};

    int             nType = -1;
    const char      *pMethod = NULL;


    if( path_.compare( "/PING", Qt::CaseInsensitive ) == 0 )
    {
        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
    }
    else if( path_.contains( "/EST" ) == true )
    {
        QByteArray rsp;

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        ret = procEST( path_.toStdString().c_str(), &binReq, &binRsp );
        if( ret != 0 )
        {
            elog( QString( "fail procCMP(%1)" ).arg( JERR(ret)) );
            goto end;
        }

        log( "ProcEST OK" );

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
        //    log( QString( "Response: %1" ).arg( getHexString( &binRsp )));

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "accept: application/cmp-response";
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "content-type: application/cmp-response";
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
    else if( path_.contains( "/ACME" ) == true )
    {
        QByteArray rsp;
        QStringList     rspHeaders;

        log( QString( "Content Length: %1" ).arg( content_len_ ));
        JS_BIN_set( &binReq, (const unsigned char *)body_.data(), content_len_ );

        ret = procACME( method_, path_, &binReq, rspHeaders, &binRsp );
        if( ret != 0 )
        {
            elog( QString( "fail procCMP(%1)" ).arg( JERR(ret)) );
            goto end;
        }

        log( "ProcACME OK" );

        QString strLen = QString( "%1" ).arg( binRsp.nLen );

        pMethod = JS_HTTP_getStatusMsg( JS_HTTP_STATUS_OK );
        //    log( QString( "Response: %1" ).arg( getHexString( &binRsp )));

        rsp = QByteArray( pMethod );
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "accept: application/cmp-response";
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "content-type: application/cmp-response";
        rsp += "\r\n";
        tls_client_->write( rsp );

        rsp = "Content-Length: ";
        rsp += strLen;
        rsp += "\r\n";
        tls_client_->write( rsp );

        for( int i = 0; i < rspHeaders.size(); i++ )
        {
            QString strHeader = rspHeaders.at( i );
            rsp = strHeader.toUtf8();
            rsp += "\r\n";
            tls_client_->write( rsp );
        }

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
        log( QString( "Invalid URL: %1" ).arg( path_) );
        goto end;
    }


end :

    JS_BIN_reset( &binReq );
    JS_BIN_reset( &binRsp );
}

const QString ACMEServer::strACME_URL( const QString strCmd, const QString strID )
{
    QString strBase;

    if( tls_ == true )
        strBase = "https://localhost";
    else
        strBase = "http://localhost";

    strBase += QString( ":%1" ).arg( port_ );

    QString strURL = QString( "%1/ACME/%2" ).arg( strBase ).arg( strCmd );

    if( strID.length() > 0 )
        strURL += QString( "/%1" ).arg( strID );

    return strURL;
}

int ACMEServer::getChainList( BINList **ppChainList )
{
    CertRec caRec;
    DBMgr* dbMgr = manApplet->dbMgr();
    BIN binCert = {0,0};

    int ret = dbMgr->getCertRec( ca_num_, caRec );
    if( ret != 0 ) return ret;

    while( caRec.getIssuerNum() >= 0 )
    {
        JS_BIN_decodeHex( caRec.getCert().toStdString().c_str(), &binCert );
        JS_BIN_addList( ppChainList, &binCert );
        JS_BIN_reset( &binCert );

        int nNum = caRec.getIssuerNum();
        ret = dbMgr->getCertRec( nNum, caRec );
        if( ret != JSR_OK ) break;
    }

    return CKR_OK;
}

int ACMEServer::runEST_CACerts( BIN *pRsp )
{
    int ret = 0;
    char *pPEM = NULL;

    DBMgr* dbMgr = manApplet->dbMgr();

    JS_BIN_encodePEM( JS_PEM_TYPE_CERTIFICATE, &ca_cert_, &pPEM );

    if( pPEM )
    {
        JS_BIN_set( pRsp, (unsigned char *)pPEM, strlen( pPEM ));
        JS_free( pPEM );
        pPEM = NULL;
    }

    CertRec certRec;
    dbMgr->getCertRec( ca_num_, certRec );
    int nIssueNum = certRec.getIssuerNum();

    while( nIssueNum > 0 )
    {
        BIN binCert = {0,0};

        ret = dbMgr->getCertRec( nIssueNum, certRec );
        if( ret < 0 ) break;

        JS_BIN_decodeHex( certRec.getCert().toStdString().c_str(), &binCert );
        JS_BIN_encodePEM( JS_PEM_TYPE_CERTIFICATE, &binCert, &pPEM );

        JS_BIN_reset( &binCert );
        if( pPEM == NULL ) break;

        JS_BIN_append( pRsp, (unsigned char *)pPEM, strlen(pPEM));
        JS_free( pPEM );
        pPEM = NULL;
        nIssueNum = certRec.getIssuerNum();
    }

end :
    if( pPEM ) JS_free( pPEM );

    return ret;
}

int ACMEServer::runEST_SimpleEnroll( const BIN *pReq, BIN *pRsp )
{
    int ret = 0;
    char *pCSR = NULL;
    int nType = -1;
    BIN binCSR = {0,0};
    BIN binNewCert = {0,0};
    BIN binSigned = {0,0};

    char *pBase64 = NULL;

    JS_BIN_string( pReq, &pCSR );
//    JS_BIN_decodePEM( pCSR, &nType, &binCSR );
    JS_BIN_decodeBase64( pCSR, &binCSR );

    ret = issueCert( &binCSR, &binNewCert );
    if( ret != 0 ) goto end;

    JS_CMS_makeSignedDataOnly( &binNewCert, &binSigned );

    JS_BIN_encodeBase64( &binSigned, &pBase64 );
    JS_BIN_set( pRsp, (unsigned char *)pBase64, strlen( pBase64 ));

end :
    if( pBase64 ) JS_free( pBase64 );
    if( pCSR ) JS_free( pCSR );
    JS_BIN_reset( &binCSR );
    JS_BIN_reset( &binNewCert );

    return ret;
}

int ACMEServer::runEST_SimpleReenroll( const BIN *pReq, BIN *pRsp )
{
    return runEST_SimpleEnroll( pReq, pRsp );
}

int ACMEServer::runEST_CSRAttrs( BIN *pRsp )
{
    int ret = 0;
    BIN binOID = {0,0};
    BIN binSeq = {0,0};
    JCertInfo sCertInfo;

    char sOID[1024];
    char *pBase64 = NULL;
    unsigned char sSeq[2] = {0x30, 0x00};

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));
    memset( sOID, 0x00, sizeof(sOID));

    JS_PKI_getCertInfo( &ca_cert_, &sCertInfo, NULL );

    JS_PKI_getOIDFromSN( sCertInfo.pSignAlgorithm, sOID );
    JS_PKI_getOIDFromString( sOID, &binOID );
    sSeq[1] = binOID.nLen;

    JS_BIN_set( &binSeq, sSeq, sizeof(sSeq));
    JS_BIN_appendBin( &binSeq, &binOID );

    JS_BIN_encodeBase64( &binSeq, &pBase64 );

    if( pBase64 ) JS_BIN_set( pRsp, (unsigned char *)pBase64, strlen(pBase64 ));

end :
    JS_PKI_resetCertInfo( &sCertInfo );
    JS_BIN_reset( &binOID );
    JS_BIN_reset( &binSeq );
    if( pBase64 ) JS_free( pBase64 );

    return ret;
}

int ACMEServer::runACME_Directory( QJsonObject& rspJson )
{
    /*
    "keyChange": "https://localhost:14000/rollover-account-key",
    "meta": {
        "externalAccountRequired": false,
        "profiles": {
            "default": "The profile you know and love",
            "shortlived": "A short-lived cert profile, without actual enforcement"
        },
        "termsOfService": "data:text/plain,Do%20what%20thou%20wilt"
    },
    "newAccount": "https://localhost:14000/sign-me-up",
    "newNonce": "https://localhost:14000/nonce-plz",
    "newOrder": "https://localhost:14000/order-plz",
    "renewalInfo": "https://localhost:14000/draft-ietf-acme-ari-03/renewalInfo",
    "revokeCert": "https://localhost:14000/revoke-cert"
    */

    rspJson[kACME_KeyChange] = strACME_URL(kACME_KeyChange);
    rspJson[kACME_NewAccount] = strACME_URL(kACME_NewAccount);
    rspJson[kACME_NewNonce] = strACME_URL(kACME_NewNonce);
    rspJson[kACME_NewOrder] = strACME_URL(kACME_NewOrder);
    rspJson[kACME_RenewalInfo] = strACME_URL(kACME_RenewalInfo);
    rspJson[kACME_RevokeCert] = strACME_URL(kACME_RevokeCert);

    return JSR_OK;
}

void ACMEServer::makeACMEFail( const QString strType, const QString strDetail, int nStatus, QJsonObject& rspJson )
{
    rspJson["type"] = strType;
    rspJson["detail"] = strDetail;
    rspJson["status"] = nStatus;
}

int ACMEServer::checkDNS_01( const QString strDNS, const QString strCID, const BIN *pPub )
{
    int ret = JSR_ERR;
    QString strKeyAuth;

    QString strURL;
    BIN binSrc = {0,0};
    BIN binHash = {0,0};
    char *pAuthKey = NULL;

    QString strThumbPrint = ACMEObject::getThumbPrint( pPub );
    strKeyAuth = QString("%1.%2").arg( strCID ).arg( strThumbPrint );
    manApplet->log( QString( "keyAuthorization: %1").arg( strKeyAuth ));

    JS_BIN_set( &binSrc, (unsigned char *)strKeyAuth.toStdString().c_str(), strKeyAuth.length() );
    JS_PKI_genHash( "SHA256", &binSrc, &binHash );
    JS_BIN_encodeBase64URL( &binHash, &pAuthKey );

    QString strExpected = pAuthKey;
    strURL = QString( "_acme-challenge.%1.").arg( strDNS );

    QStringList listVal = dns_01_.split( "|" );

    if( listVal.size() >= 3 )
    {
        QString strHost = listVal.at(1);
        int nPort = listVal.at(2).toInt();
        if( nPort <= 0 ) nPort = 53;

        BIN binQuery = {0,0};
        BIN binRsp = {0,0};
        int nType = -1;
        JStrList *pStrList = NULL;
        JStrList *pCurList = NULL;

        unsigned char packet[4096];

        memset( packet, 0x00, sizeof(packet));

        ret = JS_DNS_makeQuery( JS_DNS_TYPE_TXT, strDNS.toStdString().c_str(), &binQuery );
        if( ret != JSR_OK )
        {
            manApplet->elog( QString( "makeQuery failed: %1" ).arg(ret));
            goto end;
        }

        int nRetry = 3;
        int nTimeout = 5; //secs

        ret = JS_DNS_askQuery( strHost.toStdString().c_str(), nPort, &binQuery, nRetry, nTimeout, &binRsp );
        if( ret != JSR_OK )
        {
            manApplet->elog( QString( "askQuery failed: %1" ).arg(ret));
            goto end;
        }

        ret = JS_DNS_parseRsp( &binRsp, &nType, &pStrList );
        if( ret != JSR_OK )
        {
            manApplet->elog( QString( "parseRsp failed: %1" ).arg(ret));
            goto end;
        }

        pCurList = pStrList;
        while( pCurList )
        {
            if( strExpected.compare( pCurList->pStr, Qt::CaseInsensitive ) == 0 )
            {
                ret = JSR_OK;
                break;
            }

            pCurList = pCurList->pNext;
        }

        if( pStrList ) JS_UTIL_resetStrList( &pStrList );
    }
    else
    {
        QDnsLookup dns;
        dns.setType(QDnsLookup::TXT);
        dns.setName( strURL );
        dns.lookup();

        QList<QDnsTextRecord> dnsList = dns.textRecords();

        for( int i = 0; i < dnsList.size(); i++ )
        {
            if( strExpected.compare( dnsList.at(i).name(), Qt::CaseInsensitive ) == 0 )
            {
                ret = JSR_OK;
                break;
            }
        }
    }


end :
    JS_BIN_reset( &binSrc );
    JS_BIN_reset( &binHash );
    if( pAuthKey ) JS_free( pAuthKey );

    return ret;
}

int ACMEServer::checkHTTP_01( const QString strDNS, const QString strCID, const BIN *pPub )
{
    int ret = 0;
    int status = 0;
    char *pRsp = NULL;

    QString strKeyAuth;
    QString strURL;
    QString strThumbPrint = ACMEObject::getThumbPrint( pPub );

    QStringList listVal = http_01_.split( "|" );

    if( listVal.size() >= 3 )
    {
        QString strHost = listVal.at(1);
        int nPort = listVal.at(2).toInt();
        if( nPort <= 0 ) nPort = 80;

        strURL = QString( "http://%1:%2/.well-known/acme-challenge/%3" ).arg( strHost ).arg( nPort ).arg( strCID );
    }
    else
    {
        strURL = QString( "http://%1/.well-known/acme-challenge/%2" ).arg( strDNS ).arg( strCID );
    }

    strKeyAuth = QString("%1.%2").arg( strCID ).arg( strThumbPrint );

    manApplet->log( QString( "keyAuthorization: %1").arg( strKeyAuth ));

    ret = JS_HTTP_requestGet( strURL.toStdString().c_str(), &status, &pRsp );
    if( ret != JSR_OK ) return ret;

    manApplet->log( QString( "Rsp: %1").arg( pRsp ));

    if( strKeyAuth.compare( QString("%1").arg(pRsp), Qt::CaseInsensitive ) != 0 )
    {
        ret = JSR_ERR;
        goto end;
    }

    ret = JSR_OK;

end :
    if( pRsp ) JS_free( pRsp );

    return ret;
}

int ACMEServer::checkTLS_ALPN_01( const QString strDNS, const QString strCID, const BIN *pPub )
{
    int ret = 0;
    int nSockFd = -1;
    QString strKeyAuth;
    QString strURL;

    BIN binCert = {0,0};
    JCertInfo sCertInfo;
    JExtensionInfoList *pExtInfoList = NULL;
    JExtensionInfoList *pCurList = NULL;

    int bSelf = 0;
    const QString strAuthOID = "1.3.6.1.5.5.7.1.31";
    BIN binSrc = {0,0};
    BIN binAuth = {0,0};
    BIN binExt = {0,0};
    BIN binExtVal = {0,0};

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));

    JS_BIN_set( &binSrc, (unsigned char *)strCID.toStdString().c_str(), strCID.length() );
    JS_PKI_genHash( "SHA256", &binSrc, &binAuth );

    QStringList listVal = tls_alpn_01_.split( "|" );

    if( listVal.size() >= 3 )
    {
        QString strHost = listVal.at(1);
        int nPort = listVal.at(2).toInt();
        if( nPort <= 0 ) nPort = 443;

        nSockFd = JS_NET_connectTimeout( strHost.toStdString().c_str(), nPort, 5 );
    }
    else
    {
        nSockFd = JS_NET_connectTimeout( strDNS.toStdString().c_str(), 443, 5 );
    }

    ret = JS_SSL_ALPNClient( nSockFd, strDNS.toStdString().c_str(), &binCert );
    if( ret != 0 )
    {
        manApplet->elog( QString( "failed to run ALPNclient: %1" ).arg(ret));
        goto end;
    }

    ret = JS_PKI_getCertInfo2( &binCert, &sCertInfo, &pExtInfoList, &bSelf );
    if( ret != 0 )
    {
        manApplet->elog( QString( "failed to get self sign certificate info: %1" ).arg(ret));
        goto end;
    }

    pCurList = pExtInfoList;
    while( pCurList )
    {
        if( strAuthOID.compare( pCurList->sExtensionInfo.pOID, Qt::CaseInsensitive) == 0 )
        {
            JS_BIN_decodeHex( pCurList->sExtensionInfo.pValue, &binExt );
            char *pExt = NULL;
            JS_PKI_getOctetValue( &binExt, &pExt );

            if( pExt )
            {
                JS_BIN_decodeHex( pExt, &binExtVal );
                JS_free( pExt );
            }


            if( JS_BIN_cmp( &binAuth, &binExtVal ) == 0 )
            {
                ret = JSR_OK;
            }
            else
            {
                manApplet->elog( QString( "Auth Value is bad [%1 : %2]" )
                                    .arg( getHexString( &binAuth ))
                                    .arg( getHexString( &binExtVal )));

                ret = JSR_INVALID_VALUE;
            }

            break;
        }

        pCurList = pCurList->pNext;
    }

end :
    JS_BIN_reset( &binCert );
    JS_PKI_resetCertInfo( &sCertInfo );
    if( pExtInfoList ) JS_PKI_resetExtensionInfoList( &pExtInfoList );
    JS_BIN_reset( &binSrc );
    JS_BIN_reset( &binAuth );
    JS_BIN_reset( &binExt );
    JS_BIN_reset( &binExtVal );
    if( nSockFd >= 0 ) JS_NET_close( nSockFd );

    return ret;
}

int ACMEServer::runACME_NewAccount( ACMEObject& acmeObj, QJsonObject& rspJson )
{
    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QString strName;
    QJsonObject objPayload;
    QJsonObject objKey;
    int nStatus = JS_ACME_STATUS_START;
    QJsonArray jConList = objPayload["contact"].toArray();

    ret = acmeObj.getPubKey( &binPub );
    if( ret != JSR_OK )
    {
        elog( QString( "failed to get public key: %1" ).arg( ret ));
        goto end;
    }

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    strName = acmeObj.getKID();
    acme_stats_.remove( strName );

    objPayload = acmeObj.getPayload();

    jConList = objPayload["contact"].toArray();
    for( int i = 0; i < jConList.size(); i++ )
    {
        QString strContact = jConList.at(i).toString();
        stat.addContact( strContact );
    }

    rspJson["status"] = getACMEStatusName( ACME_STATUS_VALID );
    rspJson["orders"] = strACME_URL( kACME_Orders, strName );
    rspJson["contact"] = stat.getContactArray();

    /* Key 는 Optional 값 */
    objKey = ACMEObject::getJWK( &binPub, "SHA256", strName );
    rspJson["key"] = objKey;
    ret = JSR_OK;

    stat.setValidTime( time(NULL) + 300 );
    stat.setPubKey( getHexString( &binPub ));
    stat.setStatus( nStatus );
    acme_stats_.insert( strName, stat );

/*
    {
        "status": "valid",
        "contact": [
            "mailto:aa@bb.com"
        ],
        "orders": "https://localhost:14000/list-orderz/745d0b2c3315699e",
        "key": {
            "kty": "RSA",
            "kid": "RSA2048",
            "alg": "RS256",
            "n": "uPfQkY4MJ-W_Sw6mRrzLtXWhnOGcyMU-6Y4pz8xBV1uICI3aBIxHWUulEUA6yeDyhFrs0Jp9u25InhKDIS0Va-n7LGhLscssDOyqluuvTrQeWFjtn9RIdbLitVF8Ij1jEHZX8ijE31vjJC06MaKbm_UP9sVAGLyIzgTJz6BXUz9sacOZ7MIwDlJO3v818ljOkTjxdFeZvl-cQ1vocW2LTP7RzifKJY7PumeaU0vQ9SVev2GXj9HoWpvEhr9M6aJ2Wt4wfJN247g-h_dcffqNBvh6An6uZiMKKkZZImu4c6rAUs8O2Ea_W2t93MbnsQgiLRQs1DtnUGxTUbE1lL2bgQ",
            "e": "AQAB"
        }
    }
*/

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_NewOrder( ACMEObject& acmeObj, QString& orderLink, QJsonObject& rspJson )
{
/*
    {
        "status": "pending",
        "expires": "2026-07-08T07:32:17Z",
        "identifiers": [
            {
                "type": "dns",
                "value": "example.com"
            }
        ],
        "profile": "shortlived",
        "finalize": "https://localhost:14000/finalize-order/b2Y8WKgmPGRk0DaEN8DToz9n97FTE-2eLZjcrT6CRD8",
        "authorizations": [
                "https://localhost:14000/authZ/-E9VbRbqYzKWSLIQugpJ9NKOGSQCbZXuOeiS2imC-WI"
        ]
    }
*/
    int ret = 0;
    QJsonArray jAuthArr;
    QJsonArray jIDArr;
    BIN binPub = {0,0};
    ACMEStat stat;
    ACMEOrder order;
    QJsonObject objPayload;

    QString strKID = acmeObj.getKID();

    int nStatus = 0;
    BIN binRand = {0,0};
    char *pOrder = NULL;

    stat = acme_stats_[strKID];    
    nStatus = stat.getStatus();

    if( nStatus < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( nStatus ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    objPayload = acmeObj.getPayload();
    jIDArr = objPayload["identifiers"].toArray();

    for( int i = 0; i < jIDArr.size(); i++ )
    {
        BIN binSrc = {0,0};
        BIN binHash = {0,0};
        char *pURL = NULL;

        QJsonObject jIDObj = jIDArr.at(i).toObject();
        QString strID = jIDObj["value"].toString();

        ACMEAuth auth;

        JS_BIN_set( &binSrc, (unsigned char *)strID.data(), strID.length() );
        JS_PKI_genHash( "SHA256", &binSrc, &binHash );
        JS_BIN_encodeBase64URL( &binHash, &pURL );

        QString strURL = strACME_URL( kACME_Authorization, pURL );
        jAuthArr.insert( 0, strURL );

        auth.status_ = ACME_STATUS_PENDING;
        auth.id_ = strID;
        auth.type_ = jIDObj["type"].toString();
        stat.addAuth( pURL, auth );

        JS_BIN_reset( &binSrc );
        JS_BIN_reset( &binHash );
        if( pURL ) JS_free( pURL );
    }

    rspJson["status"] = getACMEStatusName( ACME_STATUS_PENDING );
//    rspJson["expires"] = "2026-07-08T07:32:17Z";
    rspJson["expires"] = stat.getValidTime();
    rspJson["identifiers"] = objPayload["identifiers"].toArray();
    rspJson["profile"] = "shortlived";
    rspJson["finalize"] = strACME_URL( kACME_Finalize );
    rspJson["authorizations"] = jAuthArr;

    JS_PKI_genRandom( 16, &binRand );
    JS_BIN_encodeBase64URL( &binRand, &pOrder );

    order.status_ = ACME_STATUS_PENDING;
    order.kid_ = strKID;
    stat.addOrder( pOrder, order );
    orderLink = strACME_URL( kACME_Order, pOrder );

    nStatus |= JS_ACME_STATUS_NEWORDER;
    stat.setStatus( nStatus );

    acme_stats_.insert( strKID, stat );
    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binRand );
    if( pOrder ) JS_free( pOrder );

    return ret;
}

int ACMEServer::runACME_Authorization( ACMEObject& acmeObj, const QString strAID, QJsonObject& rspJson )
{
    /*
    {
        "status": "pending",
        "identifier": {
            "type": "dns",
            "value": "example.com"
        },
        "challenges": [
            {
                "type": "tls-alpn-01",
                "url": "https://localhost:14000/chalZ/fyq7BVDYOE3t5oSRPAiED5zHT4FPuupmzdS_4B6nBMA",
                "token": "JxHyf4HLiNNFkZmluLVXh4ArUNqyGpv19R5rHHfH5-8",
                "status": "pending"
            },
            {
                "type": "http-01",
                "url": "https://localhost:14000/chalZ/d5Ot8SKEKfj9uMD_ffS3e2BepuF5uyzLxmx6WpTGCVk",
                "token": "oJwAsBqE6Hokcfl_nR2lWaNb0-TXq_XkCj9OdK6b_WY",
                "status": "pending"
            },
            {
                "type": "dns-01",
                "url": "https://localhost:14000/chalZ/T9LnChz4C5SVgVTQFhKaRkKO91RqKB_vGAKqDJ_7aw4",
                "token": "IHXyqVDbGFraOC2LdhgUhuV0O2wzoqgSBBllcjpFIXI",
                "status": "pending"
            },
            {
                "type": "dns-account-01",
                "url": "https://localhost:14000/chalZ/X6e1LF6HxvS_FFh0F1rqfyIn71at9YUjtDGV1Lu4InA",
                "token": "bEU5v9G6ratA3ZebG1-OPoB4PLf0qhODBhfnplyycQ0",
                "status": "pending"
            }
        ],
        "expires": "2026-07-07T14:50:40Z"
    }
    */

    QJsonArray jArr;
    QJsonObject jObj;

    int ret = 0;
    QJsonArray jAuthArr;

    BIN binPub = {0,0};
    ACMEStat stat;
    QJsonObject objPayload;


    QString strKID = acmeObj.getKID();
    int nStatus = 0;
    QJsonDocument jDoc;

    stat = acme_stats_[strKID];
    nStatus = stat.getStatus();
    ACMEAuth auth = stat.getAuth( strAID );
    QJsonObject idObj;
    char *pToken = NULL;
    BIN binRand = {0,0};
    QString strValue;
    ACMEChall chall;

    if( nStatus < 0 || auth.status_ < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( nStatus ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    idObj["type"] = auth.type_;
    idObj["value"] = auth.id_;

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    JS_PKI_genRandom( 16, &binRand );
    JS_BIN_encodeBase64URL( &binRand, &pToken );
    strValue = auth.id_;

    if( (strValue.contains( "*" ) == true) && ( dns_01_.length() > 1 ) )
    {
        JS_PKI_genRandom( 16, &binRand );
        JS_BIN_encodeBase64URL( &binRand, &pToken );

        log( QString( "DNS_01 Token: %1").arg( pToken ));

        jObj["type"] = "dns-01";
        jObj["url"] = strACME_URL( kACME_Challenge, pToken );
        jObj["token"] = pToken;
        jObj["status"] = "pending";
        jArr.insert(0, jObj);

        chall.status_ = ACME_STATUS_PENDING;
        chall.auth_id_ = strAID;
        chall.type_ = kChallDns01;
        stat.addChall( pToken, chall );

        JS_BIN_reset( &binRand );
        if( pToken )
        {
            JS_free( pToken );
            pToken = NULL;
        }
    }
    else
    {
        if( http_01_.length() > 1 )
        {
            JS_PKI_genRandom( 16, &binRand );
            JS_BIN_encodeBase64URL( &binRand, &pToken );
            log( QString( "HTTP_01 Token: %1").arg( pToken ));

            jObj["type"] = "http-01";
            jObj["url"] = strACME_URL( kACME_Challenge, pToken );
            jObj["token"] = pToken;
            jObj["status"] = getACMEStatusName( ACME_STATUS_PENDING );
            jArr.insert( 0, jObj );

            chall.status_ = ACME_STATUS_PENDING;
            chall.auth_id_ = strAID;
            chall.type_ = kChallHttp01;
            stat.addChall( pToken, chall );

            JS_BIN_reset( &binRand );
            if( pToken )
            {
                JS_free( pToken );
                pToken = NULL;
            }
        }

        if( dns_01_.length() > 1 )
        {
            JS_PKI_genRandom( 16, &binRand );
            JS_BIN_encodeBase64URL( &binRand, &pToken );
            log( QString( "DNS_01 Token: %1").arg( pToken ));

            jObj["type"] = "dns-01";
            jObj["url"] = strACME_URL( kACME_Challenge, pToken );
            jObj["token"] = pToken;
            jObj["status"] = getACMEStatusName( ACME_STATUS_PENDING );
            jArr.insert( 0, jObj );

            chall.status_ = ACME_STATUS_PENDING;
            chall.auth_id_ = strAID;
            chall.type_ = kChallDns01;
            stat.addChall( pToken, chall );

            JS_BIN_reset( &binRand );
            if( pToken )
            {
                JS_free( pToken );
                pToken = NULL;
            }
        }

        if( tls_alpn_01_.length() > 1 )
        {
            JS_PKI_genRandom( 16, &binRand );
            JS_BIN_encodeBase64URL( &binRand, &pToken );
            log( QString( "TLS_ALPN_01 Token: %1").arg( pToken ));

            jObj["type"] = "tls-alpn-01";
            jObj["url"] = strACME_URL( kACME_Challenge, pToken );
            jObj["token"] = pToken;
            jObj["status"] = getACMEStatusName( ACME_STATUS_PENDING );
            jArr.insert( 0, jObj );

            chall.status_ = ACME_STATUS_PENDING;
            chall.auth_id_ = strAID;
            chall.type_ = kChallTlsAlpn01;
            stat.addChall( pToken, chall );

            JS_BIN_reset( &binRand );
            if( pToken )
            {
                JS_free( pToken );
                pToken = NULL;
            }
        }
    }

    rspJson["status"] = getACMEStatusName( ACME_STATUS_PENDING );
    rspJson["expires"] = stat.getValidTime();
    rspJson["identifier"] = idObj;
    rspJson["challenges"] = jArr;

    stat.setAuthStatus( strAID, ACME_STATUS_PROCESSING );

    nStatus |= JS_ACME_STATUS_AUTH;
    stat.setStatus( nStatus );

    acme_stats_.insert( strKID, stat );

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_Finalize( ACMEObject& acmeObj, QJsonObject& rspJson )
{
    /*
    {
        "status": "processing",
        "expires": "2026-07-08T14:37:23Z",
        "identifiers": [
            {
                "type": "dns",
                "value": "example.com"
            }
        ],
        "profile": "default",
        "finalize": "https://localhost:14000/finalize-order/NpfXMVaLW8-UZBIkOQHLeiVaAGts39QSVtTSEDu42-w",
        "authorizations": [
            "https://localhost:14000/authZ/7v5ap9bhdtX61MFBqHUXTpMd62DFi1H90EHbW-rOxBo"
        ]
    }
    */

    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objPayload;
    QJsonArray jArr;
    QString strCSR;

    BIN binCert = {0,0};
    BIN binCSR = {0,0};

    QString strKID = acmeObj.getKID();
    stat = acme_stats_[strKID];
    int nStatus = stat.getStatus();
    QStringList listAuth;

    if( nStatus < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( nStatus ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    if( stat.isAuthDone() == false )
    {
        elog( QString( "order not ready" ));
        makeErrorJson( OrderNotReady, "order not ready", rspJson );
        ret = JSR_OK;
        goto end;
    }

    objPayload = acmeObj.getPayload();
    strCSR = objPayload["csr"].toString();
    JS_BIN_decodeBase64URL( strCSR.toStdString().c_str(), &binCSR );

    ret = issueCert( &binCSR, &binCert );
    if( ret != JSR_OK ) goto end;

    stat.setCSR( strCSR );
    stat.setCert( getHexString( &binCert ));

    listAuth = stat.getAuthList();
    for( int i = 0; i < listAuth.size(); i++ )
    {
        QString strID = listAuth.at(i);
        jArr.insert( 0, strACME_URL( kACME_Authorization, strID ));
    }

    rspJson["status"] = getACMEStatusName( ACME_STATUS_PROCESSING );
    rspJson["expires"] = stat.getValidTime();
    rspJson["identifiers"] = stat.getIDListArray();
    rspJson["profile"] = "default";
    rspJson["finalize"] = strACME_URL( kACME_Finalize );
    rspJson["authorizations"] = jArr;

    nStatus |= JS_ACME_STATUS_CERTIFICATE;
    stat.setStatus( nStatus );
    acme_stats_.insert( strKID, stat );

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binCert );
    JS_BIN_reset( &binCSR );

    return ret;
}

int ACMEServer::runACME_Challenge( ACMEObject& acmeObj, const QString strCID, QJsonObject& rspJson )
{
    /*
    {
        "type": "dns-01",
        "url": "https://localhost:14000/chalZ/sW0wRYjRAe7twtBn5OE56BEpaJNqJKcfyk2DarOPGJU",
        "token": "slUfb4u4H-Dw64Fq9wWF6BvqmbCDUlVj5tNRJBOXtLU",
        "status": "processing"
    }
    */
    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objKey;

    QString strKID = acmeObj.getKID();
    stat = acme_stats_[strKID];
    int nStatus = stat.getStatus();
    ACMEChall chall = stat.getChall( strCID );
    ACMEAuth auth = stat.getAuth( chall.auth_id_ );

    if( nStatus < 0 || chall.status_ < 0 || auth.status_ < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( nStatus ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    rspJson["status"] = getACMEStatusName( ACME_STATUS_PROCESSING );
    rspJson["type"] = chall.type_;
    rspJson["url"] = strACME_URL( kACME_Challenge, strCID );
    rspJson["token"] = strCID;

    if( chall_valid_ == false )
    {
        if( chall.type_ == kChallHttp01 )
            ret = checkHTTP_01( auth.id_, strCID, &binPub );
        else if( chall.type_ == kChallTlsAlpn01 )
            ret = checkTLS_ALPN_01( auth.id_, strCID, &binPub );
        else
            ret = checkDNS_01( auth.id_, strCID, &binPub );
    }
    else
    {
        ret = JSR_OK;
    }

    if( ret == JSR_OK )
    {
        stat.setAuthStatus( chall.auth_id_, ACME_STATUS_VALID );
        stat.setChallStatus( strCID, ACME_STATUS_VALID );
        nStatus |= JS_ACME_STATUS_CHAL_DONE;
        log( QString( "%1 check OK" ).arg( chall.type_ ));
    }
    else
    {
        stat.setChallStatus( strCID, ACME_STATUS_PROCESSING );
        nStatus |= JS_ACME_STATUS_CHALLENGE;
        elog( QString( "%1 check fail: %2" ).arg( chall.type_ ).arg( ret ));
    }

    stat.setStatus( nStatus );
    acme_stats_.insert( strKID, stat );

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_Account( ACMEObject& acmeObj, const QString strKID, QJsonObject& rspJson )
{
    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objKey;

    stat = acme_stats_[strKID];

    if( stat.getStatus() < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( stat.getStatus() ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    rspJson["contact"] = stat.getContactArray();
    rspJson["status"] = getACMEStatusName( ACME_STATUS_VALID );
    rspJson["orders"] = strACME_URL( kACME_Orders, strKID );

    objKey = ACMEObject::getJWK( &binPub, "SHA256", strKID );
    rspJson["key"] = objKey;
    ret = JSR_OK;

    /*
    {
        "contact": [
            "mailto:jykim74@gmail.com"
        ],
        "key": {
            "alg": "RS256",
            "e": "AQAB",
            "kid": "RSA2048",
            "kty": "RSA",
            "n": "o-uSO8dWrkNNANT0IGzSh6mTHZRlUMuPvgiTtHU0361K81FuNNtRKm3kf91SoGFoFZvp4zUKulZE5KkSeXHpGW7NZjwrjXZM-pXY_sn2DJO_ACnDZSc3Tkfkc-Ye2rqwPbSvmH7SVe4915t_V4M1-vzQXQwEMP1BAD03-sxr_gnq5x-3VKYgXvtaQiUIh0OvdaQA44RRnFyxXv-hhN3p-4sPhN2tzlrlVQNVse1JAzhwUOZ4_VF5Lq6DE9c0F3r_os_42HebKLNP5l-OyvFgPfCi-DlAJ0n_S0q34OGBCyz4KKlKXODDhtzlVmLyl-lvO1ho05V2PqvQ7bt8K1B3Sw"
        },
        "orders": "https://localhost:14000/list-orderz/50bf9ebf4776792b",
        "status": "valid"
    }
    */

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_Location( ACMEObject& acmeObj, const QString strKID, QJsonObject& rspJson )
{
    /*
    {
        "status": "valid",
        "expires": "2026-07-14T06:53:16Z",
        "identifiers": [
            {
                "type": "dns",
                "value": "example.com"
            }
        ],
        "profile": "shortlived",
        "finalize": "https://localhost:14000/finalize-order/x6OPEYHH0Nj5AYXhREWBlf78d250j5jRzEOd0SKIIy8",
        "authorizations": [
            "https://localhost:14000/authZ/C5uDmRFsgcRtprXWjc6MozzaTfb6NXl-DvfNuW7jNLI"
        ],
        "certificate": "https://localhost:14000/certZ/119eadf8f6d15ef2"
    }
    */

    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objKey;
    QJsonArray jAuthArr;
    QString strURL;


    stat = acme_stats_[strKID];
    if( stat.getStatus() < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( stat.getStatus() ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    strURL = strACME_URL( kACME_Authorization, strKID );
    jAuthArr.insert( 0, strURL );

    rspJson["status"] = getACMEStatusName( ACME_STATUS_VALID );
    rspJson["expires"] = stat.getValidTime();
    rspJson["identifiers"] = stat.getIDListArray();
    rspJson["profile"] = "shortlived";
    rspJson["finalize"] = strACME_URL( kACME_Finalize, strKID );
    rspJson["authorizations"] = jAuthArr;
    rspJson["certificate"] = strACME_URL( kACME_Certificate, strKID );

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_Certificate( ACMEObject& acmeObj, BINList **ppCertList )
{
    /*
    -----BEGIN CERTIFICATE-----
    MIICWjCCAgCgAwIBAgIIEZ6t+PbRXvIwCgYIKoZIzj0EAwIwKDEmMCQGA1UEAxMd
    UGViYmxlIEludGVybWVkaWF0ZSBDQSA0NTNjYzAwHhcNMjYwNzEzMDY1NDA5WhcN
    MjYwNzE5MDY1NDA4WjAAMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
    lMVYefPBEl6H6tzUWLdBpcOWorHuvk/cCVyhVKg64g5Iq00ll0yrGJyVNdFlYbJG
    87qcKw8jCujbG3cxo9JvoDUi8fSZue+UQXGKYc/QjFvUZXKpfz+LiKCJOYjLRwlG
    AWw+ZycuEsdj1ZMfaTdbLJ1As+K/KscMUtwukrBu1eCa77AB+1UfRZni5/1aLiDL
    6u1YeyQwwyMif5oMg+O3xSf+TWNHeVtodq9FvB6CptBtfwHLZtIS0aDeqtSs36yC
    xhYSaiJAktC+N5BvNVYNYa1oWpD5pl0v4wJsO7Aj6uhhcEy2wowie6UJ9xkvKd9G
    BTu9bWykvyLa+cyhCCO8lwIDAQABo3EwbzAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l
    BAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAfBgNVHSMEGDAWgBSqjj2QiPkn
    PE7Yy+/9zjUCsfUxvjAZBgNVHREBAf8EDzANggtleGFtcGxlLmNvbTAKBggqhkjO
    PQQDAgNIADBFAiEAv/3ypSJkz4fUix5j6oaov55w4s4IONP8dOyxx3lN0VUCIHZb
    NayY7oMLa/IZque8J+twmQ9r9rwDqIacG1c2LWKH
    -----END CERTIFICATE-----
    -----BEGIN CERTIFICATE-----
    MIIBuTCCAV6gAwIBAgIIHQpShl3bTQcwCgYIKoZIzj0EAwIwIDEeMBwGA1UEAxMV
    UGViYmxlIFJvb3QgQ0EgMzUzMTA2MCAXDTI2MDcxMzAxMjIxNloYDzIwNTYwNzEz
    MDEyMjE2WjAoMSYwJAYDVQQDEx1QZWJibGUgSW50ZXJtZWRpYXRlIENBIDQ1M2Nj
    MDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGhG7Vuv0uGddOhJIuHz9ZNe8S+1
    ztJj+9dlvic/lbtcsaRNH4L199xShV89obxrp5hNrzvPiyBL6r6VVBovzZ6jeDB2
    MA4GA1UdDwEB/wQEAwIChDATBgNVHSUEDDAKBggrBgEFBQcDATAPBgNVHRMBAf8E
    BTADAQH/MB0GA1UdDgQWBBSqjj2QiPknPE7Yy+/9zjUCsfUxvjAfBgNVHSMEGDAW
    gBTU2o3RyS23b5iuxsmZNG6ByC6bVDAKBggqhkjOPQQDAgNJADBGAiEAmZlp+lel
    6GeBtEs5Tq/WbCqxwfzuebv3VlkoqQ9Rw9gCIQCC2qc+cuQSXrUZvWbtLI3Oyn5C
    T3QXc3+LeljOLrqBTA==
    -----END CERTIFICATE-----
    */

    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    BIN binCert = {0,0};
    QJsonObject objKey;

    QString strKID = acmeObj.getKID();
    stat = acme_stats_[strKID];
    int nStatus = stat.getStatus();

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        ret = JSR_CRYPT_VERIFY_FAIL;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        ret = JSR_ACME_NO_CERT;
        acme_stats_.remove( strKID );
        goto end;
    }

    if( (nStatus & JS_ACME_STATUS_CERTIFICATE) == 0 )
    {
        ret = JSR_ACME_NO_CERT;
        goto end;
    }

    JS_BIN_decodeHex( stat.getCert().toStdString().c_str(), &binCert );
    if( binCert.nLen <= 0 )
    {
        elog( QString( "failed to get certificate" ) );
        ret = JSR_PKI_CERT_DECODE_FAIL;
        goto end;
    }

    getChainList( ppCertList );
    JS_BIN_addList( ppCertList, &binCert );

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binCert );

    return ret;
}

int ACMEServer::runACME_Order( ACMEObject& acmeObj, const QString strOID, QJsonObject& rspJson )
{
    /*
    {
        "status": "pending",
        "expires": "2026-07-19T05:38:36Z",
        "identifiers": [
            {
                "type": "dns",
                "value": "example.com"
            }
        ],
        "profile": "shortlived",
        "finalize": "https://localhost:14000/finalize-order/NRNjqH9w3k4vmqPFq-ZnmF7iknL3lhMENnhetj76V4I",
        "authorizations": [
            "https://localhost:14000/authZ/0EWyarULx56YoG9fZbimsurLuVmrpIMuQ4TbbpGAmaQ"
        ],
        "certificate": "https://localhost:14000/aaaabbb"
    }
    */

    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objKey;
    QJsonArray jAuthArr;
    QString strURL;


    QString strKID = acmeObj.getKID();
    stat = acme_stats_[strKID];
    int nStatus = stat.getStatus();
    ACMEOrder order = stat.getOrder( strOID );
    QStringList listAuth = stat.getAuthList();

    if( nStatus < 0 || order.status_ < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( nStatus ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    for( int i = 0; i < listAuth.size(); i++ )
    {
        QString strID = listAuth.at(i);
        strURL = strACME_URL( kACME_Authorization, strID );
        jAuthArr.insert( 0, strURL );
    }

    if( nStatus & JS_ACME_STATUS_CERTIFICATE )
    {
        rspJson["status"] = getACMEStatusName( ACME_STATUS_VALID );
        rspJson["certificate"] = strACME_URL( kACME_Certificate, strKID );
    }
    else
    {
        rspJson["status"] = getACMEStatusName( ACME_STATUS_PENDING );
    }

    rspJson["expires"] = stat.getValidTime();
    rspJson["identifiers"] = stat.getIDListArray();
    rspJson["profile"] = "shortlived";
    rspJson["authorizations"] = jAuthArr;


    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer:: runACME_Orders( ACMEObject& acmeObj, const QString strKID, QJsonObject& rspJson )
{
    /*
    {
        "orders": [
            "https://localhost:14000/my-order/5kquX4gxPgEuymyknKHtHsDzTvnuAyp2Py5NzhxSrQY",
            "https://localhost:14000/my-order/Rl-ZcIKS6_CD3DX0_VecZ6ySUdTyU3chWjlNIZPLPKw"
        ]
    }
    */

    int ret = 0;
    ACMEStat stat;
    BIN binPub = {0,0};
    QJsonObject objKey;
    QJsonArray jOrderArr;
    QString strURL;

    QStringList orderList;

    stat = acme_stats_[strKID];
    if( stat.getStatus() < 0 )
    {
        elog( QString( "Status invalid: %1" ).arg( stat.getStatus() ) );
        makeErrorJson( Malformed, "STAT invalid", rspJson );
        ret = JSR_OK;
        goto end;
    }

    JS_BIN_decodeHex( stat.getPubKey().toStdString().c_str(), &binPub );

    ret = acmeObj.verifySignature( &binPub );
    if( ret != JSR_VERIFY )
    {
        elog( QString( "failed to verify signature: %1" ).arg(ret ));
        makeErrorJson( Malformed, "JWS verification error", rspJson );
        ret = JSR_OK;
        goto end;
    }

    if( stat.getValidTimeT() < time(NULL) )
    {
        elog( QString( "timeover: %1" ).arg(ret ));
        makeErrorJson( Compound, "Time is over", rspJson );
        acme_stats_.remove( strKID );
        ret = JSR_OK;
        goto end;
    }

    orderList = stat.getOrderList();

    for( int i = 0; i < orderList.size(); i++ )
    {
        QString strLink = orderList.at(i);

        strURL = strACME_URL( kACME_Order, strLink );
        jOrderArr.append( strURL );
    }

    rspJson["orders"] = jOrderArr;

    ret = JSR_OK;

end :
    JS_BIN_reset( &binPub );

    return ret;
}

int ACMEServer::runACME_KeyChange( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}

int ACMEServer::runACME_RenewalInfo( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}

int ACMEServer::runACME_RevokeCert( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}

int ACMEServer::runACME_NewAuthz( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}

int ACMEServer::runACME_Deactivate( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}

int ACMEServer::runACME_UpdateAccount( const QJsonObject request, QJsonObject& rspJson )
{
    return 0;
}
