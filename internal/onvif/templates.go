package onvif

import (
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/onvif-bridge/onvif-bridge/internal/config"
	"github.com/onvif-bridge/onvif-bridge/internal/netmgr"
)

func esc(s string) string {
	return html.EscapeString(s)
}

func soapEnvelope(body string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:tds="http://www.onvif.org/ver10/device/wsdl"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tev="http://www.onvif.org/ver10/events/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema"
            xmlns:ter="http://www.onvif.org/ver10/error">
  <s:Body>%s</s:Body>
</s:Envelope>`, body)
}

func BuildSOAPFault(subcode, reason string) string {
	return soapEnvelope(fmt.Sprintf(`
    <s:Fault>
      <s:Code>
        <s:Value>s:Sender</s:Value>
        <s:Subcode>
          <s:Value>%s</s:Value>
        </s:Subcode>
      </s:Code>
      <s:Reason>
        <s:Text xml:lang="en">%s</s:Text>
      </s:Reason>
    </s:Fault>`, esc(subcode), esc(reason)))
}

func BuildGetSystemDateAndTimeResponse(now time.Time) string {
	u := now.UTC()
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetSystemDateAndTimeResponse>
      <tds:SystemDateAndTime>
        <tt:DateTimeType>NTP</tt:DateTimeType>
        <tt:DaylightSavings>false</tt:DaylightSavings>
        <tt:TimeZone>
          <tt:TZ>UTC0</tt:TZ>
        </tt:TimeZone>
        <tt:UTCDateTime>
          <tt:Time>
            <tt:Hour>%d</tt:Hour>
            <tt:Minute>%d</tt:Minute>
            <tt:Second>%d</tt:Second>
          </tt:Time>
          <tt:Date>
            <tt:Year>%d</tt:Year>
            <tt:Month>%d</tt:Month>
            <tt:Day>%d</tt:Day>
          </tt:Date>
        </tt:UTCDateTime>
      </tds:SystemDateAndTime>
    </tds:GetSystemDateAndTimeResponse>`,
		u.Hour(), u.Minute(), u.Second(),
		u.Year(), int(u.Month()), u.Day(),
	))
}

func BuildGetCapabilitiesResponse(baseURL string) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetCapabilitiesResponse>
      <tds:Capabilities>
        <tt:Device>
          <tt:XAddr>%s/onvif/device_service</tt:XAddr>
          <tt:Network>
            <tt:IPFilter>false</tt:IPFilter>
            <tt:ZeroConfiguration>false</tt:ZeroConfiguration>
            <tt:IPVersion6>false</tt:IPVersion6>
            <tt:DynDNS>false</tt:DynDNS>
          </tt:Network>
          <tt:System>
            <tt:DiscoveryResolve>false</tt:DiscoveryResolve>
            <tt:DiscoveryBye>true</tt:DiscoveryBye>
            <tt:RemoteDiscovery>false</tt:RemoteDiscovery>
            <tt:SystemBackup>false</tt:SystemBackup>
            <tt:SystemLogging>false</tt:SystemLogging>
            <tt:FirmwareUpgrade>false</tt:FirmwareUpgrade>
            <tt:SupportedVersions>
              <tt:Major>2</tt:Major>
              <tt:Minor>60</tt:Minor>
            </tt:SupportedVersions>
          </tt:System>
          <tt:Security>
            <tt:TLS1.1>false</tt:TLS1.1>
            <tt:TLS1.2>false</tt:TLS1.2>
            <tt:OnboardKeyGeneration>false</tt:OnboardKeyGeneration>
            <tt:AccessPolicyConfig>false</tt:AccessPolicyConfig>
            <tt:X.509Token>false</tt:X.509Token>
            <tt:SAMLToken>false</tt:SAMLToken>
            <tt:KerberosToken>false</tt:KerberosToken>
            <tt:RELToken>false</tt:RELToken>
          </tt:Security>
        </tt:Device>
        <tt:Events>
          <tt:XAddr>%s/onvif/event_service</tt:XAddr>
          <tt:WSSubscriptionPolicySupport>false</tt:WSSubscriptionPolicySupport>
          <tt:WSPullPointSupport>false</tt:WSPullPointSupport>
          <tt:WSPausableSubscriptionManagerInterfaceSupport>false</tt:WSPausableSubscriptionManagerInterfaceSupport>
        </tt:Events>
        <tt:Media>
          <tt:XAddr>%s/onvif/media_service</tt:XAddr>
          <tt:StreamingCapabilities>
            <tt:RTPMulticast>false</tt:RTPMulticast>
            <tt:RTP_TCP>true</tt:RTP_TCP>
            <tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>
          </tt:StreamingCapabilities>
        </tt:Media>
      </tds:Capabilities>
    </tds:GetCapabilitiesResponse>`, esc(baseURL), esc(baseURL), esc(baseURL)))
}

func BuildGetServicesResponse(baseURL string) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetServicesResponse>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/device_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/media_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
      <tds:Service>
        <tds:Namespace>http://www.onvif.org/ver10/events/wsdl</tds:Namespace>
        <tds:XAddr>%s/onvif/event_service</tds:XAddr>
        <tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>
      </tds:Service>
    </tds:GetServicesResponse>`, esc(baseURL), esc(baseURL), esc(baseURL)))
}

func BuildGetDeviceInformationResponse(cam config.Camera) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetDeviceInformationResponse>
      <tds:Manufacturer>%s</tds:Manufacturer>
      <tds:Model>%s</tds:Model>
      <tds:FirmwareVersion>%s</tds:FirmwareVersion>
      <tds:SerialNumber>%s</tds:SerialNumber>
      <tds:HardwareId>%s</tds:HardwareId>
    </tds:GetDeviceInformationResponse>`,
		esc(cam.Manufacturer),
		esc(cam.Model),
		esc(cam.FirmwareVersion),
		esc(cam.SerialNumber),
		esc(cam.UUID),
	))
}

func BuildGetNetworkInterfacesResponse(ep netmgr.CameraEndpoint) string {
	ifName := ep.Interface
	if ifName == "" {
		ifName = "eth0"
	}
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetNetworkInterfacesResponse>
      <tds:NetworkInterfaces token="%s">
        <tt:Enabled>true</tt:Enabled>
        <tt:Info>
          <tt:Name>%s</tt:Name>
          <tt:HwAddress>%s</tt:HwAddress>
          <tt:MTU>1500</tt:MTU>
        </tt:Info>
        <tt:IPv4>
          <tt:Enabled>true</tt:Enabled>
          <tt:Config>
            <tt:Manual>
              <tt:Address>%s</tt:Address>
              <tt:PrefixLength>24</tt:PrefixLength>
            </tt:Manual>
            <tt:DHCP>false</tt:DHCP>
          </tt:Config>
        </tt:IPv4>
      </tds:NetworkInterfaces>
    </tds:GetNetworkInterfacesResponse>`, esc(ifName), esc(ifName), esc(ep.VirtualMAC), esc(ep.AdvertiseIP)))
}

func BuildGetScopesResponse(cam config.Camera, ep netmgr.CameraEndpoint) string {
	scopes := CameraScopes(cam, ep)
	var sb strings.Builder
	sb.WriteString("<tds:GetScopesResponse>")
	for _, sc := range scopes {
		sb.WriteString(fmt.Sprintf(`
      <tds:Scopes>
        <tt:ScopeDef>Fixed</tt:ScopeDef>
        <tt:ScopeItem>%s</tt:ScopeItem>
      </tds:Scopes>`, esc(sc)))
	}
	sb.WriteString("</tds:GetScopesResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetHostnameResponse(cam config.Camera) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetHostnameResponse>
      <tds:HostnameInformation>
        <tt:FromDHCP>false</tt:FromDHCP>
        <tt:Name>%s</tt:Name>
      </tds:HostnameInformation>
    </tds:GetHostnameResponse>`, esc(cam.Slug)))
}

func BuildGetDNSResponse() string {
	return soapEnvelope(`
    <tds:GetDNSResponse>
      <tds:DNSInformation>
        <tt:FromDHCP>true</tt:FromDHCP>
      </tds:DNSInformation>
    </tds:GetDNSResponse>`)
}

func BuildGetNetworkProtocolsResponse(ep netmgr.CameraEndpoint) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetNetworkProtocolsResponse>
      <tds:NetworkProtocols>
        <tt:Name>HTTP</tt:Name>
        <tt:Enabled>true</tt:Enabled>
        <tt:Port>%d</tt:Port>
      </tds:NetworkProtocols>
      <tds:NetworkProtocols>
        <tt:Name>RTSP</tt:Name>
        <tt:Enabled>true</tt:Enabled>
        <tt:Port>%d</tt:Port>
      </tds:NetworkProtocols>
    </tds:GetNetworkProtocolsResponse>`, ep.ONVIFPort, ep.RTSPPort))
}

func BuildGetDiscoveryModeResponse(discoverable bool) string {
	mode := "Discoverable"
	if !discoverable {
		mode = "NonDiscoverable"
	}
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetDiscoveryModeResponse>
      <tds:DiscoveryMode>%s</tds:DiscoveryMode>
    </tds:GetDiscoveryModeResponse>`, mode))
}

// HasSubProfile reports whether a secondary low-resolution profile_2 is available
// (either from an explicit SubStreamURL or derived from MainStreamURL).
func HasSubProfile(cam config.Camera) bool {
	return strings.TrimSpace(cam.SubStreamURL) != "" || strings.TrimSpace(cam.MainStreamURL) != ""
}

func profileAudioConfig(cam config.Camera, isSub bool) (encoding string, bitrate int, sampleRate int) {
	if cam.CodecMode != config.CodecTranscodeH264 && cam.Provider == "wyze" {
		return "G711", 64, 8000
	}
	return "AAC", 64, 16000
}

func profileAudioEncoderMeta(cam config.Camera, isSub bool) (token, name string, useCount int, encoding string, bitrate, sampleRate int) {
	mainEnc, mainBitrate, mainRate := profileAudioConfig(cam, false)
	if !HasSubProfile(cam) {
		return "audio_enc_1", "AudioEncoderConfig", 1, mainEnc, mainBitrate, mainRate
	}
	subEnc, subBitrate, subRate := profileAudioConfig(cam, true)
	if mainEnc == subEnc && mainBitrate == subBitrate && mainRate == subRate {
		return "audio_enc_1", "AudioEncoderConfig", 2, mainEnc, mainBitrate, mainRate
	}
	if isSub {
		return "audio_enc_2", "SubAudioEncoderConfig", 1, subEnc, subBitrate, subRate
	}
	return "audio_enc_1", "AudioEncoderConfig", 1, mainEnc, mainBitrate, mainRate
}

func audioEncoderConfigBody(tag, token, name string, useCount int, enc string, bitrate, sampleRate int) string {
	return fmt.Sprintf(`
      <%s token="%s">
        <tt:Name>%s</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:Encoding>%s</tt:Encoding>
        <tt:Bitrate>%d</tt:Bitrate>
        <tt:SampleRate>%d</tt:SampleRate>
        <tt:Multicast>
          <tt:Address>
            <tt:Type>IPv4</tt:Type>
            <tt:IPv4Address>0.0.0.0</tt:IPv4Address>
          </tt:Address>
          <tt:Port>0</tt:Port>
          <tt:TTL>0</tt:TTL>
          <tt:AutoStart>false</tt:AutoStart>
        </tt:Multicast>
        <tt:SessionTimeout>PT60S</tt:SessionTimeout>
      </%s>`, esc(tag), esc(token), esc(name), useCount, esc(enc), bitrate, sampleRate, esc(tag))
}

func profileGovLength(cam config.Camera, isSub bool, fps int) int {
	if cam.CodecMode == config.CodecTranscodeH264 || (isSub && strings.TrimSpace(cam.SubStreamURL) == "") {
		return 30
	}
	return fps
}

func mainDimensions(cam config.Camera) (int, int) {
	w, h := cam.Width, cam.Height
	if w <= 0 {
		w = 1920
	}
	if h <= 0 {
		h = 1080
	}
	if cam.CodecMode == config.CodecTranscodeH264 && h > 1080 {
		w = ((w * 1080 / h) + 1) &^ 1
		if w < 160 {
			w = 160
		}
		h = 1080
	}
	return w, h
}

func subDimensions(cam config.Camera) (int, int) {
	sw, sh := cam.SubWidth, cam.SubHeight
	if sw > 0 && sh > 0 {
		return sw, sh
	}
	mw, mh := mainDimensions(cam)
	sh = 360
	sw = ((mw * sh / mh) + 1) &^ 1
	if sw < 160 {
		sw = 160
	}
	return sw, sh
}

func profileVideoBitrate(cam config.Camera, isSub bool) int {
	if isSub {
		if cam.CodecMode == config.CodecTranscodeH264 || strings.TrimSpace(cam.SubStreamURL) == "" {
			return 512
		}
		return 768
	}
	if cam.CodecMode == config.CodecTranscodeH264 {
		return 2000
	}
	return 4096
}

func videoEncoderConfigBody(tag, token, name string, w, h, fps, bitrate, govLen int) string {
	return fmt.Sprintf(`
      <%s token="%s">
        <tt:Name>%s</tt:Name>
        <tt:UseCount>1</tt:UseCount>
        <tt:Encoding>H264</tt:Encoding>
        <tt:Resolution>
          <tt:Width>%d</tt:Width>
          <tt:Height>%d</tt:Height>
        </tt:Resolution>
        <tt:Quality>5</tt:Quality>
        <tt:RateControl>
          <tt:FrameRateLimit>%d</tt:FrameRateLimit>
          <tt:EncodingInterval>1</tt:EncodingInterval>
          <tt:BitrateLimit>%d</tt:BitrateLimit>
        </tt:RateControl>
        <tt:H264>
          <tt:GovLength>%d</tt:GovLength>
          <tt:H264Profile>Main</tt:H264Profile>
        </tt:H264>
        <tt:Multicast>
          <tt:Address>
            <tt:Type>IPv4</tt:Type>
            <tt:IPv4Address>0.0.0.0</tt:IPv4Address>
          </tt:Address>
          <tt:Port>0</tt:Port>
          <tt:TTL>0</tt:TTL>
          <tt:AutoStart>false</tt:AutoStart>
        </tt:Multicast>
        <tt:SessionTimeout>PT60S</tt:SessionTimeout>
      </%s>`, esc(tag), esc(token), esc(name), w, h, fps, bitrate, govLen, esc(tag))
}

func profileXML(cam config.Camera, token, name string, w, h, bitrate int, isSub bool) string {
	srcUseCount := 1
	if HasSubProfile(cam) {
		srcUseCount = 2
	}

	audioSourceBlock := ""
	audioEncoderBlock := ""
	if cam.AudioEnabled {
		audioSourceBlock = fmt.Sprintf(`
        <tt:AudioSourceConfiguration token="audio_src_1">
          <tt:Name>AudioSourceConfig</tt:Name>
          <tt:UseCount>%d</tt:UseCount>
          <tt:SourceToken>audio_1</tt:SourceToken>
        </tt:AudioSourceConfiguration>`, srcUseCount)
		encTok, encName, encUseCount, audEnc, audBitrate, audSampleRate := profileAudioEncoderMeta(cam, isSub)
		audioEncoderBlock = audioEncoderConfigBody("tt:AudioEncoderConfiguration", encTok, encName, encUseCount, audEnc, audBitrate, audSampleRate)
	}

	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	govLen := profileGovLength(cam, isSub, fps)
	videoEncBlock := videoEncoderConfigBody("tt:VideoEncoderConfiguration", "video_enc_"+token, name+"_H264", w, h, fps, bitrate, govLen)

	return fmt.Sprintf(`
      <trt:Profiles token="%s" fixed="true">
        <tt:Name>%s</tt:Name>
        <tt:VideoSourceConfiguration token="video_src_1">
          <tt:Name>VideoSourceConfig</tt:Name>
          <tt:UseCount>%d</tt:UseCount>
          <tt:SourceToken>video_1</tt:SourceToken>
          <tt:Bounds x="0" y="0" width="%d" height="%d"/>
        </tt:VideoSourceConfiguration>%s%s%s
      </trt:Profiles>`,
		esc(token), esc(name), srcUseCount, cam.Width, cam.Height, audioSourceBlock, videoEncBlock, audioEncoderBlock,
	)
}

func BuildGetProfilesResponse(cam config.Camera) string {
	mw, mh := mainDimensions(cam)
	var sb strings.Builder
	sb.WriteString("<trt:GetProfilesResponse>")
	sb.WriteString(profileXML(cam, "profile_1", "MainStream", mw, mh, profileVideoBitrate(cam, false), false))
	if HasSubProfile(cam) {
		sw, sh := subDimensions(cam)
		sb.WriteString(profileXML(cam, "profile_2", "SubStream", sw, sh, profileVideoBitrate(cam, true), true))
	}
	sb.WriteString("</trt:GetProfilesResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetProfileResponse(cam config.Camera, token string) (string, bool) {
	mw, mh := mainDimensions(cam)
	switch token {
	case "", "profile_1":
		inner := strings.ReplaceAll(profileXML(cam, "profile_1", "MainStream", mw, mh, profileVideoBitrate(cam, false), false), "<trt:Profiles", "<trt:Profile")
		inner = strings.ReplaceAll(inner, "</trt:Profiles>", "</trt:Profile>")
		return soapEnvelope("<trt:GetProfileResponse>" + inner + "</trt:GetProfileResponse>"), true
	case "profile_2":
		if !HasSubProfile(cam) {
			return "", false
		}
		sw, sh := subDimensions(cam)
		inner := strings.ReplaceAll(profileXML(cam, "profile_2", "SubStream", sw, sh, profileVideoBitrate(cam, true), true), "<trt:Profiles", "<trt:Profile")
		inner = strings.ReplaceAll(inner, "</trt:Profiles>", "</trt:Profile>")
		return soapEnvelope("<trt:GetProfileResponse>" + inner + "</trt:GetProfileResponse>"), true
	default:
		return "", false
	}
}

func BuildGetVideoSourcesResponse(cam config.Camera) string {
	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourcesResponse>
      <trt:VideoSources token="video_1">
        <tt:Framerate>%d</tt:Framerate>
        <tt:Resolution>
          <tt:Width>%d</tt:Width>
          <tt:Height>%d</tt:Height>
        </tt:Resolution>
      </trt:VideoSources>
    </trt:GetVideoSourcesResponse>`, fps, cam.Width, cam.Height))
}

func videoSourceUseCount(cam config.Camera) int {
	if HasSubProfile(cam) {
		return 2
	}
	return 1
}

func videoSourceBounds(cam config.Camera) (int, int) {
	w, h := cam.Width, cam.Height
	if w <= 0 {
		w = 1920
	}
	if h <= 0 {
		h = 1080
	}
	return w, h
}

func BuildGetVideoSourceConfigurationsResponse(cam config.Camera) string {
	w, h := videoSourceBounds(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourceConfigurationsResponse>
      <trt:Configurations token="video_src_1">
        <tt:Name>VideoSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>video_1</tt:SourceToken>
        <tt:Bounds x="0" y="0" width="%d" height="%d"/>
      </trt:Configurations>
    </trt:GetVideoSourceConfigurationsResponse>`, videoSourceUseCount(cam), w, h))
}

func BuildGetVideoSourceConfigurationResponse(cam config.Camera, token string) (string, bool) {
	if token != "" && token != "video_src_1" {
		return "", false
	}
	w, h := videoSourceBounds(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourceConfigurationResponse>
      <trt:Configuration token="video_src_1">
        <tt:Name>VideoSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>video_1</tt:SourceToken>
        <tt:Bounds x="0" y="0" width="%d" height="%d"/>
      </trt:Configuration>
    </trt:GetVideoSourceConfigurationResponse>`, videoSourceUseCount(cam), w, h)), true
}

func BuildGetCompatibleVideoSourceConfigurationsResponse(cam config.Camera) string {
	w, h := videoSourceBounds(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetCompatibleVideoSourceConfigurationsResponse>
      <trt:Configurations token="video_src_1">
        <tt:Name>VideoSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>video_1</tt:SourceToken>
        <tt:Bounds x="0" y="0" width="%d" height="%d"/>
      </trt:Configurations>
    </trt:GetCompatibleVideoSourceConfigurationsResponse>`, videoSourceUseCount(cam), w, h))
}

func BuildGetVideoSourceConfigurationOptionsResponse(cam config.Camera) string {
	w, h := videoSourceBounds(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoSourceConfigurationOptionsResponse>
      <trt:Options>
        <tt:BoundsRange>
          <tt:XRange><tt:Min>0</tt:Min><tt:Max>0</tt:Max></tt:XRange>
          <tt:YRange><tt:Min>0</tt:Min><tt:Max>0</tt:Max></tt:YRange>
          <tt:WidthRange><tt:Min>%d</tt:Min><tt:Max>%d</tt:Max></tt:WidthRange>
          <tt:HeightRange><tt:Min>%d</tt:Min><tt:Max>%d</tt:Max></tt:HeightRange>
        </tt:BoundsRange>
        <tt:VideoSourceTokensAvailable>video_1</tt:VideoSourceTokensAvailable>
      </trt:Options>
    </trt:GetVideoSourceConfigurationOptionsResponse>`, w, w, h, h))
}

func videoEncoderConfigsListXML(cam config.Camera) string {
	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	mw, mh := mainDimensions(cam)
	var sb strings.Builder
	sb.WriteString(videoEncoderConfigBody("trt:Configurations", "video_enc_profile_1", "MainStream_H264", mw, mh, fps, profileVideoBitrate(cam, false), profileGovLength(cam, false, fps)))
	if HasSubProfile(cam) {
		sw, sh := subDimensions(cam)
		sb.WriteString(videoEncoderConfigBody("trt:Configurations", "video_enc_profile_2", "SubStream_H264", sw, sh, fps, profileVideoBitrate(cam, true), profileGovLength(cam, true, fps)))
	}
	return sb.String()
}

func BuildGetVideoEncoderConfigurationsResponse(cam config.Camera) string {
	return soapEnvelope("<trt:GetVideoEncoderConfigurationsResponse>" + videoEncoderConfigsListXML(cam) + "</trt:GetVideoEncoderConfigurationsResponse>")
}

func BuildGetCompatibleVideoEncoderConfigurationsResponse(cam config.Camera) string {
	return soapEnvelope("<trt:GetCompatibleVideoEncoderConfigurationsResponse>" + videoEncoderConfigsListXML(cam) + "</trt:GetCompatibleVideoEncoderConfigurationsResponse>")
}

func BuildGetVideoEncoderConfigurationResponse(cam config.Camera, token string) (string, bool) {
	fps := cam.FPS
	if fps <= 0 {
		fps = 20
	}
	switch token {
	case "", "video_enc_profile_1":
		mw, mh := mainDimensions(cam)
		return soapEnvelope("<trt:GetVideoEncoderConfigurationResponse>" +
			videoEncoderConfigBody("trt:Configuration", "video_enc_profile_1", "MainStream_H264", mw, mh, fps, profileVideoBitrate(cam, false), profileGovLength(cam, false, fps)) +
			"</trt:GetVideoEncoderConfigurationResponse>"), true
	case "video_enc_profile_2":
		if !HasSubProfile(cam) {
			return "", false
		}
		sw, sh := subDimensions(cam)
		return soapEnvelope("<trt:GetVideoEncoderConfigurationResponse>" +
			videoEncoderConfigBody("trt:Configuration", "video_enc_profile_2", "SubStream_H264", sw, sh, fps, profileVideoBitrate(cam, true), profileGovLength(cam, true, fps)) +
			"</trt:GetVideoEncoderConfigurationResponse>"), true
	default:
		return "", false
	}
}

func BuildGetGuaranteedNumberOfVideoEncoderInstancesResponse(cam config.Camera) string {
	count := 1
	if HasSubProfile(cam) {
		count = 2
	}
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetGuaranteedNumberOfVideoEncoderInstancesResponse>
      <trt:TotalNumber>%d</trt:TotalNumber>
      <trt:H264>%d</trt:H264>
    </trt:GetGuaranteedNumberOfVideoEncoderInstancesResponse>`, count, count))
}

func BuildGetVideoEncoderConfigurationOptionsResponse(cam config.Camera) string {
	mw, mh := mainDimensions(cam)
	sw, sh := subDimensions(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetVideoEncoderConfigurationOptionsResponse>
      <trt:Options>
        <tt:QualityRange><tt:Min>1</tt:Min><tt:Max>10</tt:Max></tt:QualityRange>
        <tt:H264>
          <tt:ResolutionsAvailable><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:ResolutionsAvailable>
          <tt:ResolutionsAvailable><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:ResolutionsAvailable>
          <tt:GovLengthRange><tt:Min>1</tt:Min><tt:Max>120</tt:Max></tt:GovLengthRange>
          <tt:FrameRateRange><tt:Min>1</tt:Min><tt:Max>30</tt:Max></tt:FrameRateRange>
          <tt:EncodingIntervalRange><tt:Min>1</tt:Min><tt:Max>1</tt:Max></tt:EncodingIntervalRange>
          <tt:H264ProfilesSupported>Main</tt:H264ProfilesSupported>
          <tt:H264ProfilesSupported>High</tt:H264ProfilesSupported>
        </tt:H264>
      </trt:Options>
    </trt:GetVideoEncoderConfigurationOptionsResponse>`, mw, mh, sw, sh))
}

func BuildGetAudioSourcesResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioSourcesResponse/>`)
	}
	return soapEnvelope(`
    <trt:GetAudioSourcesResponse>
      <trt:AudioSources token="audio_1">
        <tt:Channels>1</tt:Channels>
      </trt:AudioSources>
    </trt:GetAudioSourcesResponse>`)
}

func BuildGetAudioSourceConfigurationsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioSourceConfigurationsResponse/>`)
	}
	useCount := 1
	if HasSubProfile(cam) {
		useCount = 2
	}
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetAudioSourceConfigurationsResponse>
      <trt:Configurations token="audio_src_1">
        <tt:Name>AudioSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>audio_1</tt:SourceToken>
      </trt:Configurations>
    </trt:GetAudioSourceConfigurationsResponse>`, useCount))
}

func BuildGetAudioSourceConfigurationResponse(cam config.Camera, token string) (string, bool) {
	if !cam.AudioEnabled || (token != "" && token != "audio_src_1") {
		return "", false
	}
	useCount := 1
	if HasSubProfile(cam) {
		useCount = 2
	}
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetAudioSourceConfigurationResponse>
      <trt:Configuration token="audio_src_1">
        <tt:Name>AudioSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>audio_1</tt:SourceToken>
      </trt:Configuration>
    </trt:GetAudioSourceConfigurationResponse>`, useCount)), true
}

func BuildGetAudioEncoderConfigurationsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioEncoderConfigurationsResponse/>`)
	}
	mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate := profileAudioEncoderMeta(cam, false)
	var sb strings.Builder
	sb.WriteString("<trt:GetAudioEncoderConfigurationsResponse>")
	sb.WriteString(audioEncoderConfigBody("trt:Configurations", mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate))
	if HasSubProfile(cam) {
		subTok, subName, subUse, subEnc, subBitrate, subRate := profileAudioEncoderMeta(cam, true)
		if subTok != mainTok {
			sb.WriteString(audioEncoderConfigBody("trt:Configurations", subTok, subName, subUse, subEnc, subBitrate, subRate))
		}
	}
	sb.WriteString("</trt:GetAudioEncoderConfigurationsResponse>")
	return soapEnvelope(sb.String())
}

func BuildGetAudioEncoderConfigurationResponse(cam config.Camera, token string) (string, bool) {
	if !cam.AudioEnabled {
		return "", false
	}
	mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate := profileAudioEncoderMeta(cam, false)
	if token == "" || token == mainTok {
		return soapEnvelope("<trt:GetAudioEncoderConfigurationResponse>" +
			audioEncoderConfigBody("trt:Configuration", mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate) +
			"</trt:GetAudioEncoderConfigurationResponse>"), true
	}
	if HasSubProfile(cam) {
		subTok, subName, subUse, subEnc, subBitrate, subRate := profileAudioEncoderMeta(cam, true)
		if token == subTok {
			return soapEnvelope("<trt:GetAudioEncoderConfigurationResponse>" +
				audioEncoderConfigBody("trt:Configuration", subTok, subName, subUse, subEnc, subBitrate, subRate) +
				"</trt:GetAudioEncoderConfigurationResponse>"), true
		}
	}
	return "", false
}

func BuildGetAudioEncoderConfigurationOptionsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioEncoderConfigurationOptionsResponse><trt:Options/></trt:GetAudioEncoderConfigurationOptionsResponse>`)
	}
	return soapEnvelope(`
    <trt:GetAudioEncoderConfigurationOptionsResponse>
      <trt:Options>
        <tt:Options>
          <tt:Encoding>G711</tt:Encoding>
          <tt:BitrateList>
            <tt:Items>64</tt:Items>
          </tt:BitrateList>
          <tt:SampleRateList>
            <tt:Items>8000</tt:Items>
          </tt:SampleRateList>
        </tt:Options>
        <tt:Options>
          <tt:Encoding>AAC</tt:Encoding>
          <tt:BitrateList>
            <tt:Items>64</tt:Items>
          </tt:BitrateList>
          <tt:SampleRateList>
            <tt:Items>16000</tt:Items>
          </tt:SampleRateList>
        </tt:Options>
      </trt:Options>
    </trt:GetAudioEncoderConfigurationOptionsResponse>`)
}

func BuildGetCompatibleAudioSourceConfigurationsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetCompatibleAudioSourceConfigurationsResponse/>`)
	}
	useCount := videoSourceUseCount(cam)
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetCompatibleAudioSourceConfigurationsResponse>
      <trt:Configurations token="audio_src_1">
        <tt:Name>AudioSourceConfig</tt:Name>
        <tt:UseCount>%d</tt:UseCount>
        <tt:SourceToken>audio_1</tt:SourceToken>
      </trt:Configurations>
    </trt:GetCompatibleAudioSourceConfigurationsResponse>`, useCount))
}

func BuildGetAudioSourceConfigurationOptionsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetAudioSourceConfigurationOptionsResponse><trt:Options/></trt:GetAudioSourceConfigurationOptionsResponse>`)
	}
	return soapEnvelope(`
    <trt:GetAudioSourceConfigurationOptionsResponse>
      <trt:Options>
        <tt:InputTokensAvailable>audio_1</tt:InputTokensAvailable>
      </trt:Options>
    </trt:GetAudioSourceConfigurationOptionsResponse>`)
}

func BuildGetCompatibleAudioEncoderConfigurationsResponse(cam config.Camera) string {
	if !cam.AudioEnabled {
		return soapEnvelope(`<trt:GetCompatibleAudioEncoderConfigurationsResponse/>`)
	}
	mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate := profileAudioEncoderMeta(cam, false)
	var sb strings.Builder
	sb.WriteString("<trt:GetCompatibleAudioEncoderConfigurationsResponse>")
	sb.WriteString(audioEncoderConfigBody("trt:Configurations", mainTok, mainName, mainUse, mainEnc, mainBitrate, mainRate))
	if HasSubProfile(cam) {
		subTok, subName, subUse, subEnc, subBitrate, subRate := profileAudioEncoderMeta(cam, true)
		if subTok != mainTok {
			sb.WriteString(audioEncoderConfigBody("trt:Configurations", subTok, subName, subUse, subEnc, subBitrate, subRate))
		}
	}
	sb.WriteString("</trt:GetCompatibleAudioEncoderConfigurationsResponse>")
	return soapEnvelope(sb.String())
}

func BuildSetSynchronizationPointResponse() string {
	return soapEnvelope(`<trt:SetSynchronizationPointResponse/>`)
}

func BuildSetVideoEncoderConfigurationResponse() string {
	return soapEnvelope(`<trt:SetVideoEncoderConfigurationResponse/>`)
}

func BuildSetVideoSourceConfigurationResponse() string {
	return soapEnvelope(`<trt:SetVideoSourceConfigurationResponse/>`)
}

func BuildSetAudioSourceConfigurationResponse() string {
	return soapEnvelope(`<trt:SetAudioSourceConfigurationResponse/>`)
}

func BuildSetAudioEncoderConfigurationResponse() string {
	return soapEnvelope(`<trt:SetAudioEncoderConfigurationResponse/>`)
}

func BuildGetNetworkDefaultGatewayResponse() string {
	return soapEnvelope(`<tds:GetNetworkDefaultGatewayResponse><tds:NetworkGateway/></tds:GetNetworkDefaultGatewayResponse>`)
}

func BuildGetWsdlUrlResponse(baseURL string) string {
	return soapEnvelope(fmt.Sprintf(`
    <tds:GetWsdlUrlResponse>
      <tds:WsdlUrl>%s/onvif/device_service?wsdl</tds:WsdlUrl>
    </tds:GetWsdlUrlResponse>`, esc(baseURL)))
}

func BuildGetStreamUriResponse(rtspURI string) string {
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetStreamUriResponse>
      <trt:MediaUri>
        <tt:Uri>%s</tt:Uri>
        <tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>
        <tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>
        <tt:Timeout>PT60S</tt:Timeout>
      </trt:MediaUri>
    </trt:GetStreamUriResponse>`, esc(rtspURI)))
}

func BuildGetSnapshotUriResponse(snapURI string) string {
	return soapEnvelope(fmt.Sprintf(`
    <trt:GetSnapshotUriResponse>
      <trt:MediaUri>
        <tt:Uri>%s</tt:Uri>
        <tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>
        <tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>
        <tt:Timeout>PT60S</tt:Timeout>
      </trt:MediaUri>
    </trt:GetSnapshotUriResponse>`, esc(snapURI)))
}

func BuildGetEventPropertiesResponse() string {
	return soapEnvelope(`
    <tev:GetEventPropertiesResponse>
      <tev:TopicNamespaceLocation>http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation>
      <tev:FixedTopicSet>true</tev:FixedTopicSet>
      <tev:TopicExpressionDialect>http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet</tev:TopicExpressionDialect>
      <tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect>
    </tev:GetEventPropertiesResponse>`)
}

// CameraScopes returns ONVIF scope URIs advertised in WS-Discovery and GetScopes.
func CameraScopes(cam config.Camera, ep netmgr.CameraEndpoint) []string {
	safeName := strings.ReplaceAll(strings.TrimSpace(cam.Name), " ", "_")
	safeModel := strings.ReplaceAll(strings.TrimSpace(cam.Model), " ", "_")
	return []string{
		"onvif://www.onvif.org/type/video_encoder",
		"onvif://www.onvif.org/type/Network_Video_Transmitter",
		"onvif://www.onvif.org/Profile/Streaming",
		"onvif://www.onvif.org/hardware/" + safeModel,
		"onvif://www.onvif.org/name/" + safeName,
		"onvif://www.onvif.org/MAC/" + ep.VirtualMAC,
	}
}
