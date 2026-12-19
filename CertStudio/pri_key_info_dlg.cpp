/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "js_bin.h"
#include "js_pki.h"
#include "js_pki_raw.h"
#include "js_pki_tools.h"
#include "js_pkcs11.h"

#include "man_applet.h"
#include "db_mgr.h"
#include "pri_key_info_dlg.h"
#include "settings_mgr.h"
#include "mainwindow.h"
#include "js_pkcs11.h"
#include "js_pki_tools.h"
#include "js_error.h"
#include "commons.h"
#include "export_dlg.h"


PriKeyInfoDlg::PriKeyInfoDlg(QWidget *parent) :
    QDialog(parent)
{
    key_num_ = -1;
    is_pri_ = false;

    memset( &key_, 0x00, sizeof(BIN));

    setupUi(this);

    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));

    connect( mRSA_NText, SIGNAL(textChanged()), this, SLOT(changeRSA_N()));
    connect( mRSA_EText, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_E(const QString&)));
    connect( mRSA_DText, SIGNAL(textChanged()), this, SLOT(changeRSA_D()));
    connect( mRSA_PText, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_P(const QString&)));
    connect( mRSA_QText, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_Q(const QString&)));
    connect( mRSA_DMP1Text, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_DMP1(const QString&)));
    connect( mRSA_DMQ1Text, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_DMQ1(const QString&)));
    connect( mRSA_IQMPText, SIGNAL(textChanged(const QString&)), this, SLOT(changeRSA_IQMP(const QString&)));

    connect( mECC_PubXText, SIGNAL(textChanged()), this, SLOT(changeECC_PubX()));
    connect( mECC_PubYText, SIGNAL(textChanged()), this, SLOT(changeECC_PubY()));
    connect( mECC_PrivateText, SIGNAL(textChanged()), this, SLOT(changeECC_Private()));

    connect( mDSA_GText, SIGNAL(textChanged()), this, SLOT(changeDSA_G()));
    connect( mDSA_PText, SIGNAL(textChanged()), this, SLOT(changeDSA_P()));
    connect( mDSA_QText, SIGNAL(textChanged(const QString&)), this, SLOT(changeDSA_Q(const QString&)));
    connect( mDSA_PublicText, SIGNAL(textChanged()), this, SLOT(changeDSA_Public()));
    connect( mDSA_PrivateText, SIGNAL(textChanged(const QString&)), this, SLOT(changeDSA_Private(const QString&)));

    connect( mRawPublicText, SIGNAL(textChanged()), this, SLOT(changeRawPublic()));
    connect( mRawPrivateText, SIGNAL(textChanged()), this, SLOT(changeRawPrivate()));

    connect( mExportBtn, SIGNAL(clicked()), this, SLOT(clickExport()));
    connect( mInsertToHSMBtn, SIGNAL(clicked()), this, SLOT(clickInsertToHSM()));

    mCloseBtn->setDefault(true);

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);

    mRSATab->layout()->setSpacing(5);
    mRSATab->layout()->setMargin(5);
    mECCTab->layout()->setSpacing(5);
    mECCTab->layout()->setMargin(5);
    mDSATab->layout()->setSpacing(5);
    mDSATab->layout()->setMargin(5);
    mRawTab->layout()->setSpacing(5);
    mRawTab->layout()->setMargin(5);
#endif

    initialize();
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

PriKeyInfoDlg::~PriKeyInfoDlg()
{
    JS_BIN_reset( &key_ );
}

void PriKeyInfoDlg::setKeyNum( int key_num, bool bPri )
{
    KeyPairRec keyRec;
    DBMgr* dbMgr = manApplet->dbMgr();
    key_num_ = key_num;
    is_pri_ = bPri;

    if( dbMgr == NULL ) return;
    dbMgr->getKeyPairRec( key_num_, keyRec );
    QString strAlg = keyRec.getAlg();
    QString strLabel;

    if( bPri == true )
    {
        if( isPKCS11Private( strAlg ) == true )
        {
            readPrivateKeyHSM( keyRec );
        }
        else if( isInternalPrivate( strAlg ) == true )
        {
            readPrivateKey( keyRec );
        }

        strLabel = tr( "Private Key Information" );
        mKeyBtn->setIcon( QIcon(":/images/pri_key.png" ));
    }
    else
    {
        mInsertToHSMBtn->hide();
        readPublicKey( keyRec );

        strLabel = tr( "Public Key Information" );
        mKeyBtn->setIcon( QIcon(":/images/pub_key.png" ));
    }

    mTitleLabel->setText( strLabel );
}

void PriKeyInfoDlg::setPrivateKey( const BIN *pPriKey )
{
    key_num_ = -1;
    is_pri_ = true;
    mInsertToHSMBtn->hide();

    JS_BIN_reset( &key_ );
    JS_BIN_copy( &key_, pPriKey );
    setKey( pPriKey, true );
}

void PriKeyInfoDlg::setPublicKey( const BIN *pPubKey )
{
    key_num_ = -1;
    is_pri_ = false;
    mInsertToHSMBtn->hide();

    JS_BIN_reset( &key_ );
    JS_BIN_copy( &key_, pPubKey );
    setKey( pPubKey, false );
}

void PriKeyInfoDlg::initialize()
{
    mKeyTab->setTabEnabled(0, false);
    mKeyTab->setTabEnabled(1, false);
    mKeyTab->setTabEnabled(2, false);
    mKeyTab->setTabEnabled(3, false);

    if( manApplet->settingsMgr()->PKCS11Use() == false )
        mInsertToHSMBtn->hide();
}

void PriKeyInfoDlg::showEvent(QShowEvent *event)
{

}

void PriKeyInfoDlg::setRSAKey( const BIN *pKey, bool bPri )
{
    int ret = 0;
    JRSAKeyVal  sRSAKey;

    if( pKey == NULL || pKey->nLen <= 0 ) return;

    memset( &sRSAKey, 0x00, sizeof(sRSAKey));

    if( bPri == true )
    {
        ret = JS_PKI_getRSAKeyVal( pKey, &sRSAKey );
    }
    else
    {
        setEnableRSA_D( false );
        setEnableRSA_P( false );
        setEnableRSA_Q( false );
        setEnableRSA_DMP1( false );
        setEnableRSA_DMQ1( false );
        setEnableRSA_IQMP( false );

        ret = JS_PKI_getRSAKeyValFromPub( pKey, &sRSAKey );
    }

    if( ret == 0 )
    {
        mRSA_NText->setPlainText( sRSAKey.pN );
        mRSA_EText->setText( sRSAKey.pE );

        if( manApplet->settingsMgr()->showPriInfo() == true )
        {
            mRSA_DText->setPlainText( sRSAKey.pD );
            mRSA_PText->setText( sRSAKey.pP );
            mRSA_QText->setText( sRSAKey.pQ );
            mRSA_DMP1Text->setText( sRSAKey.pDMP1 );
            mRSA_DMQ1Text->setText( sRSAKey.pDMQ1 );
            mRSA_IQMPText->setText( sRSAKey.pIQMP );
        }
        else
        {
            mRSA_DText->setPlainText( "[hidden]" );
            mRSA_PText->setText( "[hidden]" );
            mRSA_QText->setText( "[hidden]" );
            mRSA_DMP1Text->setText( "[hidden]" );
            mRSA_DMQ1Text->setText( "[hidden]" );
            mRSA_IQMPText->setText( "[hidden]" );
        }
    }

    JS_PKI_resetRSAKeyVal( &sRSAKey );
}

void PriKeyInfoDlg::setECCKey( const BIN *pKey, bool bPri )
{
    int ret = 0;
    JECKeyVal sECKey;

    if( pKey == NULL || pKey->nLen <= 0 ) return;

    memset( &sECKey, 0x00, sizeof(sECKey));

    if( bPri == true )
    {
        ret = JS_PKI_getECKeyVal( pKey, &sECKey );
    }
    else
    {
        setEnableECC_Private( false );
        ret = JS_PKI_getECKeyValFromPub( pKey, &sECKey );
    }

    if( ret == 0 )
    {
        QString strSN = JS_PKI_getSNFromOID( sECKey.pCurveOID );
        mECC_CurveOIDText->setText( QString( "%1" ).arg(sECKey.pCurveOID) );
        mECC_CurveSNText->setText( strSN );

        mECC_PubXText->setPlainText( sECKey.pPubX );
        mECC_PubYText->setPlainText( sECKey.pPubY );

        if( manApplet->settingsMgr()->showPriInfo() == true )
            mECC_PrivateText->setPlainText( sECKey.pPrivate );
        else
            mECC_PrivateText->setPlainText( "[hidden]" );
    }

    JS_PKI_resetECKeyVal( &sECKey );
}

void PriKeyInfoDlg::setDSAKey( const BIN *pKey, bool bPri )
{
    int ret = 0;
    JDSAKeyVal sDSAKey;

    if( pKey == NULL || pKey->nLen <= 0 ) return;

    memset( &sDSAKey, 0x00, sizeof(sDSAKey));

    if( bPri == true )
    {
        ret = JS_PKI_getDSAKeyVal( pKey, &sDSAKey );
    }
    else
    {
        setEnableDSA_Private( false );
        ret = JS_PKI_getDSAKeyValFromPub( pKey, &sDSAKey );
    }

    if( ret == 0 )
    {
        mDSA_GText->setPlainText( sDSAKey.pG );
        mDSA_PText->setPlainText( sDSAKey.pP );
        mDSA_QText->setText( sDSAKey.pQ );
        mDSA_PublicText->setPlainText( sDSAKey.pPublic );

        if( manApplet->settingsMgr()->showPriInfo() == true )
            mDSA_PrivateText->setText( sDSAKey.pPrivate );
        else
            mDSA_PrivateText->setText( "[hidden]" );
    }

    JS_PKI_resetDSAKeyVal( &sDSAKey );
}

void PriKeyInfoDlg::setRawKey( const BIN *pKey, bool bPri )
{
    int ret = 0;

    JRawKeyVal sRawKeyVal;
    if( pKey == NULL || pKey->nLen <= 0 ) return;

    memset( &sRawKeyVal, 0x00, sizeof(sRawKeyVal));

    if( bPri == true )
    {
//        setEnableRawPublic( false );
        ret = JS_PKI_getRawKeyVal( pKey, &sRawKeyVal );
    }
    else
    {
        setEnableRawPrivate( false );
        ret = JS_PKI_getRawKeyValFromPub( pKey, &sRawKeyVal );
    }

    if( ret == 0 )
    {
        mRawNameText->setText( sRawKeyVal.pAlg );
        mRawParamText->setText( sRawKeyVal.pParam );
        mRawPublicText->setPlainText( sRawKeyVal.pPub );

        if( manApplet->settingsMgr()->showPriInfo() == true )
            mRawPrivateText->setPlainText( sRawKeyVal.pPri );
        else
            mRawPrivateText->setPlainText( "[hidden]" );
    }

    JS_PKI_resetRawKeyVal( &sRawKeyVal );
    mInsertToHSMBtn->hide();
}

void PriKeyInfoDlg::setRSAKey( CK_OBJECT_HANDLE hKey, bool bPri )
{
    int ret = 0;
    BIN binVal = {0,0};
    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();

    if( bPri == true )
    {

    }
    else
    {
        setEnableRSA_D( false );
        setEnableRSA_P( false );
        setEnableRSA_Q( false );
        setEnableRSA_DMP1( false );
        setEnableRSA_DMQ1( false );
        setEnableRSA_IQMP( false );
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_PUBLIC_EXPONENT, &binVal );
    if( ret == CKR_OK )
    {
        mRSA_EText->setText( getHexString( &binVal ) );
        JS_BIN_reset( &binVal );
    }
    else
    {
        mRSA_EText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_MODULUS, &binVal );
    if( ret == CKR_OK )
    {
        mRSA_NText->setPlainText( getHexString( &binVal ) );
        JS_BIN_reset( &binVal );
    }
    else
    {
        mRSA_NText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    if( bPri == true )
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_PRIVATE_EXPONENT, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_DText->setPlainText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_DText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }

        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_PRIME_1, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_PText->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_PText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }

        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_PRIME_2, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_QText->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_QText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }

        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EXPONENT_1, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_DMP1Text->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_DMP1Text->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }

        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EXPONENT_2, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_DMQ1Text->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_DMQ1Text->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }

        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_COEFFICIENT, &binVal );
        if( ret == CKR_OK )
        {
            mRSA_IQMPText->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRSA_IQMPText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }

    JS_BIN_reset( &binVal );
}

void PriKeyInfoDlg::setECCKey( CK_OBJECT_HANDLE hKey, bool bPri )
{
    int ret = 0;
    BIN binVal = {0,0};

    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();

    char sTextOID[1024];

    if( bPri == true )
    {

    }
    else
    {
        setEnableECC_Private( false );
    }

    JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EC_PARAMS, &binVal );
    if( ret == CKR_OK )
    {
        JS_PKI_getStringFromOID( &binVal, sTextOID );
        JS_BIN_reset( &binVal );

        QString strSN = JS_PKI_getSNFromOID( sTextOID );

        mECC_CurveOIDText->setText( sTextOID );
        mECC_CurveSNText->setText( strSN );
    }
    else
    {
        mECC_CurveOIDText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    if( bPri == false )
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EC_POINT, &binVal );
        if( ret == CKR_OK )
        {
            int nPubLen = (binVal.nLen - 3) / 2;
            mECC_PubXText->setPlainText( getHexString( &binVal.pVal[3], nPubLen));
            mECC_PubYText->setPlainText( getHexString( &binVal.pVal[3 + nPubLen], nPubLen));

            JS_BIN_reset( &binVal );
        }
        else
        {
            mECC_PubXText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
            mECC_PubYText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }
    else
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_VALUE, &binVal );
        if( ret == CKR_OK )
        {
            mECC_PrivateText->setPlainText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mECC_PrivateText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }

    JS_BIN_reset( &binVal );
}

void PriKeyInfoDlg::setDSAKey( CK_OBJECT_HANDLE hKey, bool bPri )
{
    int ret = 0;
    BIN binVal = {0,0};

    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();

    if( bPri == true )
    {

    }
    else
    {
        setEnableDSA_Private( false );
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_PRIME, &binVal );
    if( ret == CKR_OK )
    {
        mDSA_PText->setPlainText( getHexString( &binVal ) );
        JS_BIN_reset( &binVal );
    }
    else
    {
        mDSA_PText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_SUBPRIME, &binVal );
    if( ret == CKR_OK )
    {
        mDSA_QText->setText( getHexString( &binVal ) );
        JS_BIN_reset( &binVal );
    }
    else
    {
        mDSA_QText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_BASE, &binVal );
    if( ret == CKR_OK )
    {
        mDSA_GText->setPlainText( getHexString( &binVal ) );
        JS_BIN_reset( &binVal );
    }
    else
    {
        mDSA_GText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
    }

    if( bPri == true )
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_VALUE, &binVal );
        if( ret == CKR_OK )
        {
            mDSA_PrivateText->setText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mDSA_PrivateText->setText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }
    else
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_VALUE, &binVal );
        if( ret == CKR_OK )
        {
            mDSA_PublicText->setPlainText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mDSA_PublicText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }

    JS_BIN_reset( &binVal );
}

void PriKeyInfoDlg::setRawKey( CK_OBJECT_HANDLE hKey,  bool bPri )
{
    int ret = 0;
    BIN binVal = {0,0};
    QString strParam;

    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();

    if( bPri == true )
    {
//        setEnableRawPublic( false );
    }
    else
    {
        setEnableRawPrivate( false );
    }

    ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EC_PARAMS, &binVal );
    if( ret == CKR_OK )
    {
        JS_BIN_reset( &binVal );
    }

    if( bPri == false )
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_EC_POINT, &binVal );
        if( ret == CKR_OK )
        {
            if( binVal.pVal[1] == 32 )
                strParam = JS_EDDSA_PARAM_NAME_25519;
            else
                strParam = JS_EDDSA_PARAM_NAME_448;

            mRawPublicText->setPlainText( getHexString( &binVal.pVal[2], binVal.nLen - 2 ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRawPublicText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }
    else
    {
        ret = JS_PKCS11_GetAttributeValue2( pCTX, hKey, CKA_VALUE, &binVal );
        if( ret == CKR_OK )
        {
            if( binVal.nLen == 32 )
                strParam = JS_EDDSA_PARAM_NAME_25519;
            else
                strParam = JS_EDDSA_PARAM_NAME_448;

            mRawPrivateText->setPlainText( getHexString( &binVal ) );
            JS_BIN_reset( &binVal );
        }
        else
        {
            mRawPrivateText->setPlainText( QString( "[0x%1] %2" ).arg( ret, 0, 16 ).arg( JS_PKCS11_GetErrorMsg( ret )));
        }
    }

    mRawParamText->setText( strParam );
    mRawNameText->setText( JS_PKI_KEY_NAME_EDDSA );
    JS_BIN_reset( &binVal );
}


void PriKeyInfoDlg::changeRSA_N()
{
    QString strN = mRSA_NText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strN );
    mRSA_NLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_E( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_ELenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_D()
{
    QString strD = mRSA_DText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strD );
    mRSA_DLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_P( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_PLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_Q( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_QLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_DMP1( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_DMP1LenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_DMQ1( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_DMQ1LenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRSA_IQMP( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mRSA_IQMPLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeECC_PubX()
{
    QString strPubX = mECC_PubXText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strPubX );
    mECC_PubXLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeECC_PubY()
{
    QString strPubY = mECC_PubYText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strPubY );
    mECC_PubYLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeECC_Private()
{
    QString strPrivate = mECC_PrivateText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strPrivate );
    mECC_PrivateLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeDSA_G()
{
    QString strG = mDSA_GText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strG );
    mDSA_GLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeDSA_P()
{
    QString strP = mDSA_PText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strP );
    mDSA_PLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeDSA_Q( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mDSA_QLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeDSA_Public()
{
    QString strPublic = mDSA_PublicText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strPublic );
    mDSA_PublicLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeDSA_Private( const QString& text )
{
    QString strLen = getDataLenString( DATA_HEX, text );
    mDSA_PrivateLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRawPublic()
{
    QString strRawPublic = mRawPublicText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strRawPublic );
    mRawPublicLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::changeRawPrivate()
{
    QString strRawPrivte = mRawPrivateText->toPlainText();
    QString strLen = getDataLenString( DATA_HEX, strRawPrivte );
    mRawPrivateLenText->setText( QString("%1").arg(strLen));
}

void PriKeyInfoDlg::clickClear()
{
    mRSA_DText->clear();
    mRSA_EText->clear();
    mRSA_NText->clear();
    mRSA_PText->clear();
    mRSA_QText->clear();
    mRSA_DMP1Text->clear();
    mRSA_DMQ1Text->clear();
    mRSA_IQMPText->clear();

    mECC_PubXText->clear();
    mECC_PubYText->clear();
    mECC_CurveOIDText->clear();
    mECC_CurveSNText->clear();
    mECC_PrivateText->clear();

    mDSA_GText->clear();
    mDSA_PText->clear();
    mDSA_QText->clear();
    mDSA_PublicText->clear();
    mDSA_PrivateText->clear();

    mRawNameText->clear();
    mRawParamText->clear();
    mRawPublicText->clear();
    mRawPrivateText->clear();
}

void PriKeyInfoDlg::clickExport()
{
    ExportDlg exportDlg;

    if( is_pri_ == true )
    {
        exportDlg.setName( QString( "%1_private" ).arg( mKIDText->text() ));
        exportDlg.setPrivateKey( &key_ );
    }
    else
    {
        exportDlg.setName( QString( "%1_public" ).arg( mKIDText->text() ));
        exportDlg.setPublicKey( &key_ );
    }

    exportDlg.exec();
}

int PriKeyInfoDlg::readPrivateKey( KeyPairRec& keyRec )
{
    BIN binPub = {0,0};
    BIN binKID = {0,0};

    QString strAlg = keyRec.getAlg();

    JS_BIN_reset( &key_ );
    manApplet->getPriKey( keyRec.getPrivateKey(), &key_ );

    JS_PKI_getPubKeyFromPriKey( &key_, &binPub );
    JS_PKI_getKeyIdentifier( &binPub, &binKID );
//    mKIDText->setText( getHexString(&binKID));
    setFixedLineText( mKIDText, getHexString( &binKID ));

    if( strAlg == JS_PKI_KEY_NAME_RSA )
    {
        mKeyTab->setCurrentIndex(0);
        mKeyTab->setTabEnabled(0, true);
        setRSAKey( &key_ );
    }
    else if( strAlg == JS_PKI_KEY_NAME_ECDSA || strAlg == JS_PKI_KEY_NAME_SM2 )
    {
        mKeyTab->setCurrentIndex(1);
        mKeyTab->setTabEnabled(1, true);

        if( strAlg == JS_PKI_KEY_NAME_SM2 )
            mInsertToHSMBtn->hide();

        setECCKey( &key_ );
    }
    else if( strAlg == JS_PKI_KEY_NAME_DSA )
    {
        mKeyTab->setCurrentIndex( 2 );
        mKeyTab->setTabEnabled(2, true);
        setDSAKey( &key_ );
    }
    else if( strAlg == JS_PKI_KEY_NAME_EDDSA || strAlg == JS_PKI_KEY_NAME_ML_DSA || strAlg == JS_PKI_KEY_NAME_SLH_DSA )
    {
        mKeyTab->setCurrentIndex( 3 );
        mKeyTab->setTabEnabled(3, true);
        mKeyTab->setTabText(3, strAlg );
        setRawKey( &key_ );

        if( strAlg != JS_PKI_KEY_NAME_EDDSA )
            mInsertToHSMBtn->hide();
    }
    else
    {
        manApplet->warningBox( tr("Private key algorithm(%1) not supported").arg( strAlg ), this);
    }

    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binKID );

    return 0;
}

int PriKeyInfoDlg::readPrivateKeyHSM( KeyPairRec& keyRec )
{
    int ret = 0;
    QString strAlg = keyRec.getAlg();

    CK_OBJECT_HANDLE hKey = -1;

    int nIndex = manApplet->settingsMgr()->slotIndex();
    QString strPIN = manApplet->settingsMgr()->PKCS11Pin();

    BIN binID = {0,0};
    BIN binPub = {0,0};
    BIN binKID = {0,0};

    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();
    ret = getP11Session( pCTX, nIndex, strPIN );

    if( ret != 0 )
    {
        manApplet->warnLog( tr("failed to get PKCS11 Session: %1").arg(ret), this );
        return JSR_ERR;
    }

    mInsertToHSMBtn->setEnabled( false );

    JS_BIN_decodeHex( keyRec.getPrivateKey().toStdString().c_str(), &binID );

    JS_PKCS11_getPriHandle( pCTX, &binID, &hKey );

    JS_PKCS11_getPublicKey( pCTX, hKey, &binPub );
    if( binPub.nLen > 0 )
    {
        JS_PKI_getKeyIdentifier( &binPub, &binKID );
        setFixedLineText( mKIDText, getHexString( &binKID ));
    }

    hKey = getHandleHSM( pCTX, CKO_PRIVATE_KEY, &binID );
    if( hKey <= 0 )
    {
        manApplet->warnLog( tr("failed to get private key handle"), this );
        ret = JSR_ERR2;
        goto end;
    }

    JS_PKCS11_getPrivateKey( pCTX, hKey, &key_ );

    if( strAlg == kMechPKCS11_RSA )
    {
        mKeyTab->setCurrentIndex(0);
        mKeyTab->setTabEnabled(0, true);
        setRSAKey( hKey );
    }
    else if( strAlg == kMechPKCS11_ECDSA )
    {
        mKeyTab->setCurrentIndex(1);
        mKeyTab->setTabEnabled(1, true);
        setECCKey( hKey );
    }
    else if( strAlg == kMechPKCS11_DSA )
    {
        mKeyTab->setCurrentIndex( 2 );
        mKeyTab->setTabEnabled(2, true);
        setDSAKey( hKey );
    }
    else if( strAlg == kMechPKCS11_EDDSA )
    {
        mKeyTab->setCurrentIndex( 3 );
        mKeyTab->setTabEnabled(3, true);
        mKeyTab->setTabText( 3, JS_PKI_KEY_NAME_EDDSA );
        setRawKey( hKey );
    }
    else
    {
        manApplet->warningBox( tr("Private key algorithm(%1) not supported").arg( strAlg ), this);
        ret = JSR_ERR3;
        goto end;
    }

    if( key_.nLen <= 0 ) mExportBtn->setEnabled( false );
    ret = 0;

end :
    JS_PKCS11_CloseSession( pCTX );
    JS_BIN_reset( &binID );
    JS_BIN_reset( &binPub );
    JS_BIN_reset( &binKID );

    return ret;
}

void PriKeyInfoDlg::setKey( const BIN *pKey, bool bPri )
{
    clickClear();

    int nKeyType = -1;
    BIN binPub = {0,0};
    BIN binKID = {0,0};
    QString strLabel;

    if( pKey == NULL || pKey->nLen <= 0 )
        return;

    if( bPri == true )
    {
        strLabel = tr( "Private Key Information" );
        JS_PKI_getPubKeyFromPriKey( pKey, &binPub );
        nKeyType = JS_PKI_getPriKeyType( pKey );
        mKeyBtn->setIcon( QIcon(":/images/pri_key.png" ));
    }
    else
    {
        strLabel = tr( "Public Key Information" );
        JS_BIN_copy( &binPub, pKey );
        nKeyType = JS_PKI_getPubKeyType( pKey );
        mKeyBtn->setIcon( QIcon(":/images/pub_key.png" ));
    }

    mTitleLabel->setText( strLabel );
    JS_PKI_getKeyIdentifier( &binPub, &binKID );

    //    mKIDText->setText( getHexString( &binKID ));
    setFixedLineText( mKIDText, getHexString( &binKID ));

    if( nKeyType < 0 ) return;

    if( nKeyType == JS_PKI_KEY_TYPE_RSA )
    {
        mKeyTab->setCurrentIndex(0);
        mKeyTab->setTabEnabled(0, true);
        setRSAKey( pKey, bPri );
    }
    else if( nKeyType == JS_PKI_KEY_TYPE_ECDSA || nKeyType == JS_PKI_KEY_TYPE_SM2 )
    {
        mKeyTab->setCurrentIndex(1);
        mKeyTab->setTabEnabled(1, true);
        setECCKey( pKey, bPri );
    }
    else if( nKeyType == JS_PKI_KEY_TYPE_DSA )
    {
        mKeyTab->setCurrentIndex( 2 );
        mKeyTab->setTabEnabled(2, true);
        setDSAKey( nKeyType, bPri );
    }
    else if( nKeyType == JS_PKI_KEY_TYPE_EDDSA
             || nKeyType == JS_PKI_KEY_TYPE_ML_KEM
             || nKeyType == JS_PKI_KEY_TYPE_ML_DSA
             || nKeyType == JS_PKI_KEY_TYPE_SLH_DSA )
    {
        QString strAlg = JS_PKI_getKeyAlgName( nKeyType );
        mKeyTab->setCurrentIndex( 3 );
        mKeyTab->setTabText( 3, strAlg );
        mKeyTab->setTabEnabled(3, true);
        setRawKey( pKey, bPri );
    }
    else
    {
        manApplet->warningBox( tr("Private key algorithm(%1) not supported").arg( nKeyType ), this);
    }

    JS_BIN_reset( &binKID );
    JS_BIN_reset( &binPub );
}


void PriKeyInfoDlg::readPublicKey( KeyPairRec& keyRec )
{
    BIN binKID = {0,0};
    QString strAlg = keyRec.getAlg();

    JS_BIN_reset( &key_ );
    JS_BIN_decodeHex( keyRec.getPublicKey().toStdString().c_str(), &key_ );

    JS_PKI_getKeyIdentifier( &key_, &binKID );
    setFixedLineText( mKIDText, getHexString( &binKID ));

    if( strAlg == JS_PKI_KEY_NAME_RSA || strAlg == kMechPKCS11_RSA )
    {
        mKeyTab->setCurrentIndex(0);
        mKeyTab->setTabEnabled(0, true);
        setRSAKey( &key_, false );
    }
    else if( strAlg == JS_PKI_KEY_NAME_ECDSA || strAlg == kMechPKCS11_ECDSA || strAlg == JS_PKI_KEY_NAME_SM2 )
    {
        mKeyTab->setCurrentIndex(1);
        mKeyTab->setTabEnabled(1, true);

        if( strAlg == JS_PKI_KEY_NAME_SM2 )
            mInsertToHSMBtn->hide();

        setECCKey( &key_, false );
    }
    else if( strAlg == JS_PKI_KEY_NAME_DSA || strAlg == kMechPKCS11_DSA )
    {
        mKeyTab->setCurrentIndex( 2 );
        mKeyTab->setTabEnabled(2, true);
        setDSAKey( &key_, false );
    }
    else if( strAlg == JS_PKI_KEY_NAME_EDDSA || strAlg == kMechPKCS11_EDDSA )
    {
        mKeyTab->setCurrentIndex( 3 );
        mKeyTab->setTabEnabled(3, true);
        mKeyTab->setTabText( 3, strAlg );
        setRawKey( &key_, false );
    }
    else if( strAlg == JS_PKI_KEY_NAME_ML_DSA || strAlg == JS_PKI_KEY_NAME_SLH_DSA )
    {
        mKeyTab->setCurrentIndex( 3 );
        mKeyTab->setTabEnabled(3, true);
        mKeyTab->setTabText( 3, strAlg );
        setRawKey( &key_, false );
    }
    else
    {
        manApplet->warningBox( tr("Public key algorithm(%1) not supported").arg( strAlg ), this);
    }

    JS_BIN_reset( &binKID );
}

void PriKeyInfoDlg::clickInsertToHSM()
{
    int ret = 0;
    BIN binHash = {0,0};
    JRSAKeyVal  sRSAKey;
    JECKeyVal   sECKey;
    JDSAKeyVal  sDSAKey;
    JRawKeyVal  sRawKey;

    BIN binPri = {0,0};
    BIN binPub = {0,0};

    KeyPairRec addKey;

    KeyPairRec keyRec;
    DBMgr* dbMgr = manApplet->dbMgr();

    if( manApplet->settingsMgr()->PKCS11Use() == false )
    {
        manApplet->warningBox( tr( "There is no HSM setting" ), this );
        return;
    }

    if( key_num_ <= 0 )
    {
        manApplet->warningBox( tr("This feature is not supported"), this );
        return;
    }

    dbMgr->getKeyPairRec( key_num_, keyRec );

    QString strAlg = keyRec.getAlg();
    QString strName = keyRec.getName();

    memset( &sRSAKey, 0x00, sizeof(sRSAKey));
    memset( &sECKey, 0x00, sizeof(sECKey));
    memset( &sDSAKey, 0x00, sizeof(sDSAKey));
    memset( &sRawKey, 0x00, sizeof(sRawKey));

    int nIndex = manApplet->settingsMgr()->slotIndex();
    QString strPIN = manApplet->settingsMgr()->PKCS11Pin();

    JP11_CTX *pCTX = (JP11_CTX *)manApplet->P11CTX();

    ret = getP11Session( pCTX, nIndex, strPIN );

    if( ret != 0 )
    {
        manApplet->elog( QString( "failed to get PKCS11 Session: %1" ).arg( ret ) );
        goto end;
    }

    manApplet->getPriKey( keyRec.getPrivateKey(), &binPri );

    JS_BIN_decodeHex( keyRec.getPublicKey().toStdString().c_str(), &binPub );
    JS_PKI_genHash( "SHA1", &binPub, &binHash );

    if( strAlg == JS_PKI_KEY_NAME_RSA )
    {
        JS_PKI_getRSAKeyVal( &binPri, &sRSAKey );
        ret = createRSAPrivateKeyP11( pCTX, strName, &binHash, &sRSAKey );
        if( ret != 0 ) goto end;
        ret = createRSAPublicKeyP11( pCTX, strName, &binHash, &sRSAKey );
        if( ret != 0 ) goto end;

        addKey.setAlg( kMechPKCS11_RSA );
    }
    else if( strAlg == JS_PKI_KEY_NAME_ECDSA || strAlg == JS_PKI_KEY_NAME_SM2 )
    {
        JS_PKI_getECKeyVal( &binPri, &sECKey );
        ret = createECPrivateKeyP11( pCTX, strName, &binHash, &sECKey );
        if( ret != 0 ) goto end;
        ret = createECPublicKeyP11( pCTX, strName, &binHash, &sECKey );
        if( ret != 0 ) goto end;

        addKey.setAlg( kMechPKCS11_ECDSA );
    }
    else if( strAlg == JS_PKI_KEY_NAME_DSA )
    {
        JS_PKI_getDSAKeyVal( &binPri, &sDSAKey );
        ret = createDSAPrivateKeyP11( pCTX, strName, &binHash, &sDSAKey );
        if( ret != 0 ) goto end;
        ret = createDSAPublicKeyP11( pCTX, strName, &binHash, &sDSAKey );
        if( ret != 0 ) goto end;

        addKey.setAlg( kMechPKCS11_DSA );
    }
    else if( strAlg == JS_PKI_KEY_NAME_EDDSA )
    {
        QString strED_Name = mRawNameText->text();

        addKey.setAlg( kMechPKCS11_EDDSA );
        JS_PKI_getRawKeyVal( &binPri, &sRawKey );

        ret = createEDPrivateKeyP11( pCTX, strName, &binHash, &sRawKey );
        if( ret != 0 ) goto end;
        ret = createEDPublicKeyP11( pCTX, strName, &binHash, &sRawKey );
        if( ret != 0 ) goto end;
    }
    else
    {
        manApplet->warningBox( QString( "Invalid Algorithm: %1").arg(strAlg), this );
        goto end;
    }

    if( ret == JSR_OK )
    {
        QString strMsg = tr("Successfully added private key and public key to HSM");
        manApplet->messageBox( strMsg, this );
        manApplet->log( strMsg );

        addKey.setRegTime( time(NULL) );
        addKey.setName( keyRec.getName() + "_ToHSM" );
        addKey.setPublicKey( getHexString( &binPub ));
        addKey.setParam( keyRec.getParam() );
        addKey.setPrivateKey( getHexString( &binHash ));
        addKey.setStatus(0);

        manApplet->dbMgr()->addKeyPairRec( addKey );
        manApplet->mainWindow()->createRightKeyPairList();
    }
    else
    {
        QString strMsg = tr("Failed to add private key and public key to HSM [%1]").arg(ret);
        manApplet->warningBox( strMsg, this );
        manApplet->elog( strMsg );
    }

end :
    JS_PKCS11_Logout( pCTX );
    JS_PKCS11_CloseSession( pCTX );

    JS_BIN_reset( &binHash );
    JS_BIN_reset( &binPri );
    JS_BIN_reset( &binPub );

    JS_PKI_resetRSAKeyVal( &sRSAKey );
    JS_PKI_resetECKeyVal( &sECKey );
    JS_PKI_resetDSAKeyVal( &sDSAKey );
    JS_PKI_resetRawKeyVal( &sRawKey );
}

void PriKeyInfoDlg::setEnableRSA_N( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_NLabel->setEnabled( bVal );
    mRSA_NText->setEnabled( bVal );
    mRSA_NLenText->setEnabled( bVal );

    mRSA_NText->setStyleSheet( strStyle );
    mRSA_NLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_E( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_ELabel->setEnabled( bVal );
    mRSA_EText->setEnabled( bVal );
    mRSA_ELenText->setEnabled( bVal );

    mRSA_EText->setStyleSheet( strStyle );
    mRSA_ELenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_D( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_DLabel->setEnabled( bVal );
    mRSA_DText->setEnabled( bVal );
    mRSA_DLenText->setEnabled( bVal );

    mRSA_DText->setStyleSheet( strStyle );
    mRSA_DLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_P( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_PLabel->setEnabled( bVal );
    mRSA_PText->setEnabled( bVal );
    mRSA_PLenText->setEnabled( bVal );

    mRSA_PText->setStyleSheet( strStyle );
    mRSA_PLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_Q( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_QLabel->setEnabled( bVal );
    mRSA_QText->setEnabled( bVal );
    mRSA_QLenText->setEnabled( bVal );

    mRSA_QText->setStyleSheet( strStyle );
    mRSA_QLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_DMP1( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_DMP1Label->setEnabled( bVal );
    mRSA_DMP1Text->setEnabled( bVal );
    mRSA_DMP1LenText->setEnabled( bVal );

    mRSA_DMP1Text->setStyleSheet( strStyle );
    mRSA_DMP1LenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_DMQ1( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_DMQ1Label->setEnabled( bVal );
    mRSA_DMQ1Text->setEnabled( bVal );
    mRSA_DMQ1LenText->setEnabled( bVal );

    mRSA_DMQ1Text->setStyleSheet( strStyle );
    mRSA_DMQ1LenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRSA_IQMP( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRSA_IQMPLabel->setEnabled( bVal );
    mRSA_IQMPText->setEnabled( bVal );
    mRSA_IQMPLenText->setEnabled( bVal );

    mRSA_IQMPText->setStyleSheet( strStyle );
    mRSA_IQMPLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableECC_Private( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mECC_PrivateLabel->setEnabled( bVal );
    mECC_PrivateText->setEnabled( bVal );
    mECC_PrivateLenText->setEnabled( bVal );

    mECC_PrivateText->setStyleSheet( strStyle );
    mECC_PrivateLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableECC_PubX( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mECC_PubXLabel->setEnabled( bVal );
    mECC_PubXText->setEnabled( bVal );
    mECC_PubXLenText->setEnabled( bVal );

    mECC_PubXText->setStyleSheet( strStyle );
    mECC_PubXLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableECC_PubY( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mECC_PubYLabel->setEnabled( bVal );
    mECC_PubYText->setEnabled( bVal );
    mECC_PubYLenText->setEnabled( bVal );

    mECC_PubYText->setStyleSheet( strStyle );
    mECC_PubYLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableDSA_P( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mDSA_PLabel->setEnabled( bVal );
    mDSA_PText->setEnabled( bVal );
    mDSA_PLenText->setEnabled( bVal );

    mDSA_PText->setStyleSheet( strStyle );
    mDSA_PLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableDSA_Q( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mDSA_QLabel->setEnabled( bVal );
    mDSA_QText->setEnabled( bVal );
    mDSA_QLenText->setEnabled( bVal );

    mDSA_QText->setStyleSheet( strStyle );
    mDSA_QLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableDSA_G( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mDSA_GLabel->setEnabled( bVal );
    mDSA_GText->setEnabled( bVal );
    mDSA_GLenText->setEnabled( bVal );

    mDSA_GText->setStyleSheet( strStyle );
    mDSA_GLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableDSA_Private( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mDSA_PrivateLabel->setEnabled( bVal );
    mDSA_PrivateText->setEnabled( bVal );
    mDSA_PrivateLenText->setEnabled( bVal );

    mDSA_PrivateText->setStyleSheet( strStyle );
    mDSA_PrivateLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableDSA_Public( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mDSA_PublicLabel->setEnabled( bVal );
    mDSA_PublicText->setEnabled( bVal );
    mDSA_PLenText->setEnabled( bVal );

    mDSA_PublicText->setStyleSheet( strStyle );
    mDSA_PublicLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRawPublic( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRawPublicLabel->setEnabled( bVal );
    mRawPublicText->setEnabled( bVal );
    mRawPublicLenText->setEnabled( bVal );

    mRawPublicText->setStyleSheet( strStyle );
    mRawPublicLenText->setStyleSheet( strStyle );
}

void PriKeyInfoDlg::setEnableRawPrivate( bool bVal )
{
    QString strStyle = kReadOnlyStyle;

    if( bVal == false ) strStyle = kDisableStyle;

    mRawPrivateLabel->setEnabled( bVal );
    mRawPrivateText->setEnabled( bVal );
    mRawPrivateLenText->setEnabled( bVal );

    mRawPrivateText->setStyleSheet( strStyle );
    mRawPrivateLenText->setStyleSheet( strStyle );
}
