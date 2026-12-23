package main

import "errors"

var buildVersion = "0"

func selfUpdate(bool) error {
	return errors.New("the iOS app is updated by reinstalling it")
}
