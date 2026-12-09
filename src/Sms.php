<?php
/**
 * Shared SMS adapter: numeric PNVS verification templates and standard SMS_xxx
 * templates are different products. Return vendor-shaped arrays for old callers.
 */
class Sms {
    private array $smsConfig;
    private bool $debug;
    private $transport;

    public function __construct($config, $debug = false, ?callable $transport = null) {
        $this->smsConfig = $config['sms'];
        $this->debug = (bool)$debug;
        $this->transport = $transport;
    }
    public static function isSuccessful($result): bool {
        return is_array($result) && ($result['Code'] ?? '') === 'OK'
            && (!array_key_exists('Success', $result) || $result['Success'] === true)
            && !isset($result['error']);
    }
    public static function safeIdentifier($value): string {
        return substr(preg_replace('/[^A-Za-z0-9_.:-]/', '', (string)$value), 0, 120);
    }
    public static function retryable(array $result): bool {
        if (isset($result['_retryable'])) return (bool)$result['_retryable'];
        $code = (string)($result['Code'] ?? '');
        if (in_array($code, [
            'isv.SMS_TEMPLATE_ILLEGAL','isv.SMS_SIGNATURE_ILLEGAL','isv.MOBILE_NUMBER_ILLEGAL',
            'isv.TEMPLATE_MISSING_PARAMETERS','isv.INVALID_PARAMETERS','InvalidParameter',
            'SignatureDoesNotMatch','InvalidAccessKeyId.NotFound','isv.RAM_PERMISSION_DENY',
            'isv.SMS_TEMPLATE_REJECTED','isv.SMS_SIGNATURE_REJECTED','CONFIG_INVALID'
        ], true)) return false;
        return true;
    }
    public function sendSms($templateKey, $phoneNumber, $templateParams = []): array {
        try {
            $code = (string)($this->smsConfig['template_ids'][$templateKey] ?? '');
            $isPnvs = ctype_digit($code);
            $isStandard = preg_match('/^SMS_[0-9]+$/D', $code) === 1;
            if (!$isPnvs && !$isStandard) return $this->failure('CONFIG_INVALID', false);
            // A notification must never be sent using a numeric verification template.
            if ($isPnvs && !in_array($templateKey, ['verification','registration','migration','changephone'], true)) {
                return $this->failure('CONFIG_INVALID', false);
            }
            $settings = $isStandard && isset($this->smsConfig['notifications'])
                ? array_replace($this->smsConfig, $this->smsConfig['notifications']) : $this->smsConfig;
            foreach (['access_key_id','access_key_secret','sign_name'] as $required) {
                if (empty($settings[$required])) return $this->failure('CONFIG_INVALID', false);
            }
            $params = [
                'AccessKeyId'=>$settings['access_key_id'],
                'Action'=>$isPnvs?'SendSmsVerifyCode':'SendSms',
                'Format'=>'JSON','RegionId'=>'cn-hangzhou','SignName'=>$settings['sign_name'],
                'SignatureMethod'=>'HMAC-SHA1','SignatureNonce'=>bin2hex(random_bytes(16)),
                'SignatureVersion'=>'1.0','TemplateCode'=>$code,
                'Timestamp'=>gmdate('Y-m-d\TH:i:s\Z'),'Version'=>'2017-05-25',
                ($isPnvs?'PhoneNumber':'PhoneNumbers')=>(string)$phoneNumber,
                'TemplateParam'=>json_encode($templateParams ?: new stdClass(), JSON_UNESCAPED_UNICODE|JSON_THROW_ON_ERROR),
            ];
            if ($isPnvs) {
                $params['SchemeName']='默认方案';
                if (strpos($params['TemplateParam'],'##code##')!==false) {
                    $params['CodeType']=1; $params['CodeLength']=4;
                }
            }
            ksort($params);
            $canonical = http_build_query($params,'','&',PHP_QUERY_RFC3986);
            $params['Signature']=base64_encode(hash_hmac(
                'sha1','POST&%2F&'.rawurlencode($canonical),$settings['access_key_secret'].'&',true
            ));
            $url=$isPnvs?'https://dypnsapi.aliyuncs.com/':'https://dysmsapi.aliyuncs.com/';
            $body=http_build_query($params,'','&',PHP_QUERY_RFC3986);
            if ($this->transport) {
                $response=($this->transport)($url,$body);
            } else {
                $ch=curl_init($url);
                curl_setopt_array($ch,[
                    CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>$body,
                    CURLOPT_HTTPHEADER=>['Content-Type: application/x-www-form-urlencoded'],
                    CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>3,CURLOPT_TIMEOUT=>10,
                    CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,
                ]);
                $raw=curl_exec($ch); $http=curl_getinfo($ch,CURLINFO_RESPONSE_CODE);
                $errno=curl_errno($ch); curl_close($ch);
                $response=['body'=>$raw,'http'=>$http,'errno'=>$errno];
            }
            if (($response['errno']??0)!==0 || !is_string($response['body']??null)) {
                return $this->failure('TRANSPORT_ERROR', true);
            }
            $result=json_decode($response['body'],true);
            if (!is_array($result)) return $this->failure('INVALID_RESPONSE',true);
            if (($response['http']??0)<200 || ($response['http']??0)>=300) {
                $result['Success']=false;
                $result['error']='SMS provider rejected request';
                if (($result['Code']??'')==='OK' || empty($result['Code'])) $result['Code']='HTTP_ERROR';
            }
            if (!self::isSuccessful($result)) {
                $result['error']='SMS request failed';
                error_log('[sms] template='.self::safeIdentifier($templateKey)
                    .' code='.self::safeIdentifier($result['Code']??'UNKNOWN')
                    .' request_id='.self::safeIdentifier($result['RequestId']??''));
            }
            // No query strings, credentials, phone numbers or verification values are logged.
            return $result;
        } catch (Throwable $e) {
            return $this->failure('TRANSPORT_ERROR',true);
        }
    }
    private function failure(string $code, bool $retryable): array {
        return ['Code'=>$code,'Success'=>false,'error'=>'SMS request failed','_retryable'=>$retryable];
    }
}
