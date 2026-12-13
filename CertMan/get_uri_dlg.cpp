/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "get_uri_dlg.h"
#include "mainwindow.h"
#include "man_applet.h"
#include "db_mgr.h"
#include "js_ldap.h"
#include "js_pki.h"
#include "js_pki_x509.h"
#include "js_pki_ext.h"
#include "js_http.h"
#include "crl_info_dlg.h"
#include "commons.h"
#include "man_tree_view.h"

const char *kUsedURI = "UsedURI";
const char *kURL = "URL";

static QStringList sDataAttributeList = {
    "caCertificate", "signCertificate", "userCertificate", "certificateRevocationList", "authorityRevocationList"
};

static QStringList sFilterList = {
    "BASE"
};

GetURIDlg::GetURIDlg(QWidget *parent) :
    QDialog(parent)
{
    setupUi(this);

    connect( mClearUsedURIBtn, SIGNAL(clicked()), this, SLOT(clickClearUsedURI()));
    connect( mGetBtn, SIGNAL(clicked()), this, SLOT(clickGet()));
    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));
    connect( mURICombo, SIGNAL(currentIndexChanged(int)), this, SLOT(changeURI(int)));

    initUI();
    mGetBtn->setDefault(true);

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);

    mURIAddrGroup->layout()->setSpacing(5);
    mURIAddrGroup->layout()->setMargin(5);

    mLDAPHostGroup->layout()->setSpacing(5);
    mLDAPHostGroup->layout()->setMargin(5);

    mLDAPSearchGroup->layout()->setSpacing(5);
    mLDAPSearchGroup->layout()->setMargin(5);
#endif

    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

GetURIDlg::~GetURIDlg()
{

}


void GetURIDlg::showEvent(QShowEvent *event)
{
    initialize();
}

void GetURIDlg::initUI()
{
    mURICombo->setEditable( true );
    mURICombo->addItems( getUsedURI() );
    mURICombo->setFocus();

    mTypeCombo->addItems(sDataAttributeList);
    mScopeCombo->addItems(sFilterList);

    mLDAPHostText->setText( "127.0.0.1" );
    mLDAPPortText->setText( "389" );
    mFilterText->setText( "(objectclass=*)" );

    connect( mUseLDAPCheck, SIGNAL(clicked()), this, SLOT(clickUseLDAPHost()));
}

void GetURIDlg::initialize()
{
    clickUseLDAPHost();
}

QStringList GetURIDlg::getUsedURI()
{
    QSettings settings;
    QStringList retList;

    settings.beginGroup( kUsedURI );
    retList = settings.value( kURL ).toStringList();
    settings.endGroup();

    return retList;
}

void GetURIDlg::saveUsedURI( const QString &strURL )
{
    if( strURL.length() <= 4 ) return;

    QSettings settings;
    settings.beginGroup( kUsedURI );
    QStringList list = settings.value( kURL ).toStringList();
    list.removeAll( strURL );
    list.insert( 0, strURL );
    settings.setValue( kURL, list );
    settings.endGroup();

    mURICombo->clear();
    mURICombo->addItems( list );
}

void GetURIDlg::clickUseLDAPHost()
{
    bool bVal = mUseLDAPCheck->isChecked();

    mLDAPHostGroup->setEnabled( bVal );
    mURIAddrGroup->setEnabled( !bVal );
}

void GetURIDlg::clickClearUsedURI()
{
    QSettings settings;
    settings.beginGroup( kUsedURI );
    settings.setValue( kURL, "" );
    settings.endGroup();

    mURICombo->clearEditText();
    mURICombo->clear();
}

void GetURIDlg::clickGet()
{
    int ret = -1;
    bool bCRL = false;
    BIN binData = {0,0};
    JCertInfo sCertInfo;
    JCRLInfo sCRLInfo;
    QString strTarget;
    QString strValidURI;

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));
    memset( &sCRLInfo, 0x00, sizeof(sCRLInfo));

    if( mUseLDAPCheck->isChecked() )
    {
        QString strHost = mLDAPHostText->text();
        QString strPort = mLDAPPortText->text();
        QString strDN = mDNText->text();

        if( strHost.length() < 1 )
        {
            manApplet->warningBox( tr( "Please enter a host" ), this );
            mLDAPHostText->setFocus();
            return;
        }

        if( strDN.length() < 1 )
        {
            manApplet->warningBox( tr( "Please enter a DN" ), this );
            mDNText->setFocus();
            return;
        }

        if( strPort.length() < 1 ) strPort = "389";

        strValidURI = QString( "ldap://%1:%2/%3" ).arg( strHost ).arg( strPort ).arg( strDN );
        ret = getLDAP( &binData );
        if( ret != 0 ) goto end;
    }
    else
    {
        QString strURL = mURICombo->currentText();
        if( strURL.length() < 1 )
        {
            manApplet->warningBox( tr( "Please enter a URL" ), this );
            mURICombo->setFocus();
            return;
        }

        strValidURI = getValidURL();
        manApplet->log( QString( "Get Address: %1").arg( strValidURI ));

        QStringList strList = strValidURI.split( ":" );
        if( strList.size() < 2 )
        {
            ret = -1;
            goto end;
        }

        QString strProto = strList.at(0);

        if( strProto == "ldap" )
            ret = getLDAP( &binData );
        else if( strProto == "http" || strProto == "https" )
            ret = getHTTP( &binData );
        else
        {
            manApplet->elog( QString("Invalid Protocol : %1").arg( strProto));
            ret = -1;
        }

        if( ret != 0 ) goto end;
    }

    ret = JS_PKI_getCertInfo( &binData, &sCertInfo, NULL );
    if( ret != 0 )
    {
        ret = JS_PKI_getCRLInfo( &binData, &sCRLInfo, NULL, NULL );
        if( ret != 0 )
        {
            manApplet->elog( "Invalid data" );
            goto end;
        }
        else
        {
            bCRL = true;
        }
    }
    else
    {
        bCRL = false;
    }

    if( bCRL == true )
    {
        ret = ImportCRL( &binData, strValidURI );
        strTarget = tr( "CRL" );
    }
    else
    {
        ret = ImportCert( &binData );
        strTarget = tr( "Certificate" );
    }

end :
    JS_PKI_resetCertInfo( &sCertInfo );
    JS_PKI_resetCRLInfo( &sCRLInfo );
    JS_BIN_reset( &binData );

    if( ret == 0 )
    {
        if( mUseLDAPCheck->isChecked() == false ) saveUsedURI( strValidURI );

        if( bCRL == false )
            manApplet->mainWindow()->createRightCertList( kImportNum );
        else
            manApplet->mainWindow()->createRightCRLList( kImportNum );

        manApplet->messageBox( tr( "URL retrieval successful: %1" ).arg( strTarget ), this );
        QDialog::accept();
    }
    else
    {
        manApplet->warningBox( tr( "Failed to retrieve URL [%1]" ).arg( ret ), this );
        QDialog::reject();
    }
}

const QString GetURIDlg::getValidURL()
{
    QString strLink;
    QString strURL = mURICombo->currentText();

    if( strURL.startsWith( "URL=", Qt::CaseInsensitive ) )
    {
        strLink = strURL.replace( "URL=", "" );
    }
    else if( strURL.startsWith( "URI=", Qt::CaseInsensitive ) )
    {
        strLink = strURL.replace( "URI=", "" );
    }
    else
    {
        strLink = strURL;
    }

    return strLink.simplified();
}

void GetURIDlg::changeURI( int index )
{
    QString strURI = mURICombo->currentText();
    mURICombo->setToolTip( strURI );
}

int GetURIDlg::getLDAP( BIN *pData )
{
    int ret = -1;
    LDAP *pLD = NULL;

    int nPort = -1;
    QString strFilter;
    int nScope = LDAP_SCOPE_BASE;
    int nType = -1;
    QString strDN = "";
    QString strHost = "";
    QString strURI;


    if( mUseLDAPCheck->isChecked() )
    {
        strHost = mLDAPHostText->text();
        nPort = mLDAPPortText->text().toInt();
        strDN = mDNText->text();
        strFilter = mFilterText->text();
    }
    else {
        char    sHost[1024];
        char    sDN[1024];
        char    sFilter[256];
        char    sAttribute[256];

        memset( sHost, 0x00, sizeof(sHost));
        memset( sDN, 0x00, sizeof(sDN) );
        memset( sFilter, 0x00, sizeof(sFilter));
        memset( sAttribute, 0x00, sizeof(sAttribute));

        strURI = getValidURL();

        ret = JS_LDAP_parseURI( strURI.toStdString().c_str(), sHost, &nPort, sDN, &nScope, sFilter, sAttribute );
        nType = JS_LDAP_getType( sAttribute );

        if( sHost[0] != 0x00 ) strHost = sHost;
        if( sDN[0] != 0x00 ) strDN = sDN;
        if( sFilter[0] != 0 ) strFilter = sFilter;
        if( strFilter.length() < 1 ) strFilter = mFilterText->text();
    }

    if( nType < 0 ) nType = JS_LDAP_getType( mTypeCombo->currentText().toStdString().c_str() );
    if( nScope < 0 ) nScope = LDAP_SCOPE_BASE;


    pLD = JS_LDAP_init( strHost.toStdString().c_str(), nPort );
    if( pLD == NULL )
    {
        manApplet->warningBox( tr("Failed to connect to LDAP server" ), this );
        return -1;
    }

    ret = JS_LDAP_bind( pLD, NULL, NULL );
    if( ret != 0 )
    {
        manApplet->warningBox( tr("Failed to bind to LDAP server"), this );
        goto end;
    }

    ret = JS_LDAP_getData( pLD, strDN.toStdString().c_str(), strFilter.toStdString().c_str(), nType, nScope, pData );
    if( ret != 0 )
    {
        manApplet->warningBox( tr( "Failed to retrieve data from the LDAP server: %1").arg(JERR(ret)), this );
        goto end;
    }

end :
    if( pLD ) JS_LDAP_close(pLD);
    return ret;
}

int GetURIDlg::getHTTP( BIN *pData )
{
    int ret = 0;
    int nStatus = 0;

    QString strURI = getValidURL();

    ret = JS_HTTP_requestGetBin2( strURI.toStdString().c_str(), NULL, NULL, &nStatus, pData );
    if( ret != 0 ) manApplet->log( QString( "HTTP data fetch failure [%1]").arg(ret));

    return ret;
}


int GetURIDlg::ImportCert( const BIN *pCert )
{
    int ret = 0;
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return -1;

    char *pHexCert = NULL;
    JCertInfo sCertInfo;
    CertRec     cert;
    JExtensionInfoList *pExtInfoList = NULL;
    int nSelf = 0;

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));

    ret = JS_PKI_getCertInfo2( pCert, &sCertInfo, &pExtInfoList, &nSelf );
    if( ret != 0 ) return ret;

    JS_BIN_encodeHex( pCert, &pHexCert );

    cert.setCert( pHexCert );
    cert.setRegTime( time(NULL));
    cert.setSubjectDN( sCertInfo.pSubjectName );
    cert.setIssuerNum( kImportNum );
    cert.setSignAlg( sCertInfo.pSignAlgorithm );
    cert.setSelf( nSelf );

    if( strcasecmp( sCertInfo.pIssuerName, sCertInfo.pSubjectName ) == 0 )
        cert.setSelf(1);

    /* need to check IsCA */
    if( mTypeCombo->currentIndex() == 0 )
        cert.setKind( JS_CERT_TYPE_CA );

    dbMgr->addCertRec( cert );

    if( pHexCert ) JS_free( pHexCert );
    JS_PKI_resetCertInfo( &sCertInfo );
    if( pExtInfoList ) JS_PKI_resetExtensionInfoList( &pExtInfoList );

    manApplet->clickTreeMenu( CM_ITEM_TYPE_IMPORT_CERT );

    return 0;
}

int GetURIDlg::ImportCRL( const BIN *pCRL, const QString strURI )
{
    int ret = 0;
    DBMgr* dbMgr = manApplet->dbMgr();
    if( dbMgr == NULL ) return -1;

    JCRLInfo sCRLInfo;
    char *pHexCRL = NULL;
    CRLRec crl;
    JExtensionInfoList *pExtInfoList = NULL;
    JRevokeInfoList *pRevokeInfoList = NULL;
    QString strExt;
    QString strCRLDP;

    memset( &sCRLInfo, 0x00, sizeof(sCRLInfo));

    ret = JS_PKI_getCRLInfo( pCRL, &sCRLInfo, &pExtInfoList, &pRevokeInfoList );
    if( ret != 0 ) return ret;

    strExt = CRLInfoDlg::getValueFromExtList( JS_PKI_ExtNameIDP, pExtInfoList );
    strCRLDP = CRLInfoDlg::getCRL_URIFromExt( strExt );

    JS_BIN_encodeHex( pCRL, &pHexCRL );

    crl.setCRL( pHexCRL );
    if( strURI.length() > 0 ) crl.setCRLDP( strURI );
    crl.setRegTime( time(NULL) );
    crl.setSignAlg( sCRLInfo.pSignAlgorithm );
    crl.setIssuerNum( kImportNum );
    crl.setThisUpdate( sCRLInfo.tThisUpdate );
    crl.setNextUpdate( sCRLInfo.tNextUpdate );
    if( strCRLDP.length() > 0 ) crl.setCRLDP( strCRLDP );

    dbMgr->addCRLRec( crl );

    if( pHexCRL ) JS_free( pHexCRL );
    JS_PKI_resetCRLInfo( &sCRLInfo );
    if( pExtInfoList ) JS_PKI_resetExtensionInfoList( &pExtInfoList );
    if( pRevokeInfoList ) JS_PKI_resetRevokeInfoList( &pRevokeInfoList );

    manApplet->clickTreeMenu( CM_ITEM_TYPE_IMPORT_CRL );

    return 0;
}
